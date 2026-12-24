//! JSON-RPC 2.0 / MCP protocol handling over stdio.
//!
//! Handles `initialize`, `notifications/initialized`, `ping`, `server/discover`, `tools/list`,
//! `tools/call`, the SEP-2663 task RPCs (`tasks/get`, `tasks/cancel`), `tasks/list`/`tasks/result`/
//! `tasks/update` (method not found) and `notifications/cancelled`. Every request runs in its
//! own tokio task and all responses are serialised through one stdout writer task; logs (if any)
//! go to stderr.

use std::collections::HashMap;
use std::io;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use super::actions;
use super::client::clamp_task_ttl_ms;
use super::error::{AdapterError, ErrorClass, UNSUPPORTED_PROTOCOL_VERSION};
use super::tasks;
use super::tools::{self, Context};

/// Every protocol revision this server serves, oldest first.
pub(crate) const PROTOCOL_VERSIONS: [&str; 5] = [
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
    "2026-07-28",
];

/// The boundary between the two MCP protocol eras: `MODERN_PROTOCOL_VERSION` is the first
/// revision of the modern surface — the revision that defines the SEP-2663 tasks extension — and
/// every revision before it is legacy-era.
///
/// MCP version negotiation answers an `initialize` with a revision the client proposed. A client
/// that proposes a revision this server does not serve, or proposes none at all, is therefore a
/// legacy peer, and answering it with a modern-only revision makes that client reject the
/// handshake outright. A server that serves only modern revisions must not answer a legacy
/// `initialize` with a modern-only one, so anything that has to guess a revision for such a
/// client guesses strictly below this boundary.
pub(crate) const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";

/// The newest revision this server serves. It is the same string as `MODERN_PROTOCOL_VERSION`
/// because the modern era holds exactly one revision here; the two are named separately because
/// they answer different questions — what is newest, and where the modern era starts.
pub(crate) const LATEST_PROTOCOL_VERSION: &str = MODERN_PROTOCOL_VERSION;

/// The revision answered when a client's `protocolVersion` is unrecognised or missing: the
/// highest revision this server serves that is strictly below `MODERN_PROTOCOL_VERSION`.
///
/// Derived from `PROTOCOL_VERSIONS` rather than spelled out a second time, so serving a later
/// legacy-era revision moves the answer with it instead of leaving a stale constant behind. The
/// revisions are calendar dates in `YYYY-MM-DD` form and the array is oldest-first, so `<`
/// compares them chronologically. The array always holds at least one legacy revision, so the
/// `max()` cannot be empty; the unreachable fallback names the oldest revision rather than
/// `LATEST_PROTOCOL_VERSION`, because guessing a modern revision is the defect this exists to
/// prevent.
fn legacy_fallback_version() -> &'static str {
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .filter(|version| *version < MODERN_PROTOCOL_VERSION)
        .max()
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

/// Negotiation state. The stdio adapter keeps one per connection (`initialize` sets it); the
/// stateless HTTP transport builds a fresh one per request from `_meta`.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) protocol_version: String,
    pub(crate) task_capable: bool,
}

impl Session {
    pub(crate) fn task_capable(&self) -> bool {
        self.task_capable && self.protocol_version == tasks::TASK_PROTOCOL_VERSION
    }
}

/// Negotiate `initialize`. Pure: the caller decides whether to keep the returned session.
///
/// A `protocolVersion` this server does not serve — or one that is absent — is answered with
/// `legacy_fallback_version()`, never with a modern-only revision: see the era boundary on
/// `MODERN_PROTOCOL_VERSION`.
pub(crate) fn initialize_response(ctx: &Context, id: &Value, params: &Value) -> (Session, Value) {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|version| PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(legacy_fallback_version());
    let client_tasks = params
        .pointer("/capabilities/extensions")
        .and_then(Value::as_object)
        .is_some_and(|extensions| extensions.contains_key(tasks::TASK_EXTENSION));
    let advertise = ctx.tasks_enabled && client_tasks && version == tasks::TASK_PROTOCOL_VERSION;
    let session = Session {
        protocol_version: version.to_owned(),
        task_capable: advertise,
    };
    let resources = json!({"listChanged": false, "subscribe": false});
    let capabilities = if advertise {
        let mut extensions = Map::new();
        extensions.insert(tasks::TASK_EXTENSION.to_owned(), json!({}));
        json!({"tools": {"listChanged": false}, "resources": resources, "extensions": extensions})
    } else {
        json!({"tools": {"listChanged": false}, "resources": resources})
    };
    let response = rpc_result(
        id,
        &json!({
            "protocolVersion": version,
            "capabilities": capabilities,
            "serverInfo": {"name": "coding-mcp", "version": env!("CARGO_PKG_VERSION")}
        }),
    );
    (session, response)
}

fn poll_interval_ms(ctx: &Context) -> u64 {
    u64::try_from(ctx.poll_interval.as_millis()).unwrap_or(u64::MAX)
}

/// Dispatch one JSON-RPC request for `session`.
pub(crate) async fn handle_request(
    ctx: &Context,
    method: &str,
    id: &Value,
    params: &Value,
    session: &Session,
) -> Value {
    match method {
        "initialize" => initialize_response(ctx, id, params).1,
        "ping" => rpc_result(id, &json!({})),
        "tools/list" => rpc_result(id, &json!({"tools": tools::definitions(&ctx.tool_filter)})),
        "tools/call" => handle_tool_call(ctx, id, params, session).await,
        "resources/list" => rpc_result(
            id,
            &json!({"resources": [], "resourceTemplates": actions::resource_templates()}),
        ),
        "resources/templates/list" => rpc_result(
            id,
            &json!({"resourceTemplates": actions::resource_templates()}),
        ),
        "resources/read" => handle_resource_read(ctx, id, params).await,
        "tasks/get" => handle_task_get(ctx, id, params, session).await,
        "tasks/cancel" => handle_task_cancel(ctx, id, params, session).await,
        "server/discover" => {
            let requested = params
                .pointer("/_meta/io.modelcontextprotocol~1protocolVersion")
                .and_then(Value::as_str);
            if let Some(version) = requested
                && !PROTOCOL_VERSIONS.contains(&version)
            {
                unsupported_protocol_version(id, version)
            } else {
                rpc_result(id, &discover_result(ctx))
            }
        }
        "tasks/list" | "tasks/result" | "tasks/update" => tasks::method_not_found_error(id, method),
        _ => rpc_error(
            id,
            -32_601,
            format!("method not found: {method}"),
            ErrorClass::Unsupported,
        ),
    }
}

/// Build the `DiscoverResult` for `server/discover` per MCP spec 2026-07-28.
///
/// Carries `supportedVersions`, `capabilities`, and `_meta.serverInfo` as the spec requires.
fn discover_result(ctx: &Context) -> Value {
    let mut capabilities = json!({"tools": {"listChanged": false}, "resources": {"listChanged": false, "subscribe": false}});
    if ctx.tasks_enabled {
        capabilities["extensions"] = json!({tasks::TASK_EXTENSION: {}});
    }
    json!({
        "supportedVersions": PROTOCOL_VERSIONS,
        "capabilities": capabilities,
        "_meta": {
            "io.modelcontextprotocol/serverInfo": {
                "name": "coding-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

/// Build the `-32022` `UnsupportedProtocolVersionError` JSON-RPC error response.
///
/// Per the spec the `data` payload carries `supported` (the versions this server serves)
/// and `requested` (the version the client asked for). This is a recognized modern error:
/// receiving it tells a client the server is modern and it should retry with a supported
/// version rather than falling back to legacy `initialize`.
pub(crate) fn unsupported_protocol_version(id: &Value, requested: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": UNSUPPORTED_PROTOCOL_VERSION,
            "message": "Unsupported protocol version",
            "data": {
                "supported": PROTOCOL_VERSIONS,
                "requested": requested
            }
        }
    })
}

async fn handle_tool_call(ctx: &Context, id: &Value, params: &Value, session: &Session) -> Value {
    let Some(params) = params.as_object() else {
        return rpc_error(
            id,
            -32_602,
            "tools/call params must be an object",
            ErrorClass::InvalidArgument,
        );
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(
            id,
            -32_602,
            "tools/call requires params.name",
            ErrorClass::InvalidArgument,
        );
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return rpc_error(
            id,
            -32_602,
            "tools/call params.arguments must be an object",
            ErrorClass::InvalidArgument,
        );
    }
    if session.task_capable() && tools::is_task_augmentable(name) {
        let ttl = requested_task_ttl(params).map_or(ctx.task_ttl_ms, clamp_task_ttl_ms);
        match tools::call_with_task(ctx, name, &args, Some(ttl)).await {
            tools::CallOutcome::Result(value) => rpc_result(id, &tasks::tool_ok(&value)),
            tools::CallOutcome::Error(error) => rpc_result(id, &tasks::tool_error(&error)),
            tools::CallOutcome::Task { record, job } => {
                let view = tasks::build_task_view(&record, &job, poll_interval_ms(ctx), None);
                rpc_result(id, &tasks::create_task_result(&view))
            }
        }
    } else {
        match tools::call(ctx, name, &args).await {
            Ok(value) => rpc_result(id, &tasks::tool_ok(&value)),
            Err(error) => rpc_result(id, &tasks::tool_error(&error)),
        }
    }
}

async fn handle_resource_read(ctx: &Context, id: &Value, params: &Value) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return rpc_error(
            id,
            -32_602,
            "resources/read requires params.uri",
            ErrorClass::InvalidArgument,
        );
    };
    match actions::read_resource(ctx, uri).await {
        Ok(value) => rpc_result(id, &value),
        Err(error) => {
            let code = match error.class {
                ErrorClass::InvalidArgument => -32_602,
                ErrorClass::NotFound => -32_002,
                _ => -32_603,
            };
            rpc_error(id, code, error.message, error.class)
        }
    }
}

async fn handle_task_get(ctx: &Context, id: &Value, params: &Value, session: &Session) -> Value {
    if !ctx.tasks_enabled {
        return tasks::method_not_found_error(id, "tasks/get");
    }
    if !session.task_capable() {
        return tasks::missing_client_capability_error(id);
    }
    let Some(task_id) = task_id_param(params) else {
        return tasks::task_not_found_error(id);
    };
    let (record, job) = match tools::task_lookup(ctx, task_id).await {
        Ok(pair) => pair,
        Err(error) => return task_lookup_error(id, &error),
    };
    if tasks::is_task_expired(&record, &job, tasks::now_unix_ms()) {
        return tasks::task_not_found_error(id);
    }
    let status = tasks::TaskStatus::from_job_status(
        job.get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
    );
    let result = if status == tasks::TaskStatus::Completed {
        tasks::embedded_result(tools::task_result(ctx, &record, &job).await)
    } else {
        None
    };
    let view = tasks::build_task_view(&record, &job, poll_interval_ms(ctx), result);
    rpc_result(id, &tasks::task_get_result(&view))
}

async fn handle_task_cancel(ctx: &Context, id: &Value, params: &Value, session: &Session) -> Value {
    if !ctx.tasks_enabled {
        return tasks::method_not_found_error(id, "tasks/cancel");
    }
    if !session.task_capable() {
        return tasks::missing_client_capability_error(id);
    }
    let Some(task_id) = task_id_param(params) else {
        return tasks::task_not_found_error(id);
    };
    let (record, job) = match tools::task_lookup(ctx, task_id).await {
        Ok(pair) => pair,
        Err(error) => return task_lookup_error(id, &error),
    };
    if tasks::is_task_expired(&record, &job, tasks::now_unix_ms()) {
        return tasks::task_not_found_error(id);
    }
    match tools::task_cancel(ctx, task_id).await {
        Ok(()) => rpc_result(id, &tasks::task_cancel_ack()),
        Err(error) if tools::is_task_not_found(&error) => tasks::task_not_found_error(id),
        Err(error) => {
            let class = error.class;
            rpc_error(id, -32_603, error.message, class)
        }
    }
}

/// The stdio adapter's per-connection state: one [`Context`] and the negotiated [`Session`].
struct Server {
    ctx: Context,
    session: Mutex<Session>,
}

impl Server {
    fn new() -> Result<Self, AdapterError> {
        Ok(Self {
            ctx: Context::new()?,
            session: Mutex::new(Session {
                protocol_version: LATEST_PROTOCOL_VERSION.to_owned(),
                task_capable: false,
            }),
        })
    }

    fn session(&self) -> Session {
        self.session.lock().map_or_else(
            |_| Session {
                protocol_version: LATEST_PROTOCOL_VERSION.to_owned(),
                task_capable: false,
            },
            |session| session.clone(),
        )
    }
}

fn requested_task_ttl(params: &Map<String, Value>) -> Option<u64> {
    params
        .get("task")
        .and_then(Value::as_object)
        .and_then(|task| task.get("ttl"))
        .and_then(Value::as_u64)
}

fn task_id_param(params: &Value) -> Option<&str> {
    params
        .get("taskId")
        .and_then(Value::as_str)
        .filter(|task_id| tasks::is_uuid_shaped(task_id))
}

fn task_lookup_error(id: &Value, error: &AdapterError) -> Value {
    if tools::is_task_not_found(error) {
        tasks::task_not_found_error(id)
    } else {
        rpc_error(id, -32_603, error.message.clone(), error.class)
    }
}

pub(crate) enum Incoming {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
    Invalid(Value),
    Ignore,
}

/// Classify one stdio message. Malformed notifications without an `id` are ignored so a noisy
/// peer cannot stall the line loop.
pub(crate) fn classify_message(line: &str) -> Incoming {
    classify(line, false)
}

/// Classify one HTTP JSON-RPC message. Unlike stdio, HTTP never ignores a structurally invalid
/// message: a JSON object with no `id` and no method (or a wrong `jsonrpc`) is an invalid request
/// (`-32600`, HTTP 400), not a notification.
pub(crate) fn classify_http_message(line: &str) -> Incoming {
    classify(line, true)
}

fn classify(line: &str, strict: bool) -> Incoming {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => {
            return Incoming::Invalid(rpc_error(
                &Value::Null,
                -32_700,
                "parse error",
                ErrorClass::InvalidArgument,
            ));
        }
    };
    if parsed.is_array() {
        return Incoming::Invalid(rpc_error(
            &Value::Null,
            -32_600,
            "batch requests are not supported",
            ErrorClass::InvalidArgument,
        ));
    }
    let Some(object) = parsed.as_object() else {
        return Incoming::Invalid(rpc_error(
            &Value::Null,
            -32_600,
            "request must be a JSON object",
            ErrorClass::InvalidArgument,
        ));
    };
    let id = object.get("id").cloned();
    let is_notification = id.is_none();
    let id_for_error = id.clone().unwrap_or(Value::Null);
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        if is_notification && !strict {
            return Incoming::Ignore;
        }
        return Incoming::Invalid(rpc_error(
            &id_for_error,
            -32_600,
            "missing method",
            ErrorClass::InvalidArgument,
        ));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        if is_notification && !strict {
            return Incoming::Ignore;
        }
        return Incoming::Invalid(rpc_error(
            &id_for_error,
            -32_600,
            "jsonrpc must be 2.0",
            ErrorClass::InvalidArgument,
        ));
    }
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    match id {
        Some(id) => Incoming::Request {
            id,
            method: method.to_owned(),
            params,
        },
        None => Incoming::Notification {
            method: method.to_owned(),
            params,
        },
    }
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn send_value(tx: &mpsc::UnboundedSender<String>, value: &Value) {
    match serde_json::to_string(value) {
        Ok(serialized) => {
            let _ = tx.send(serialized);
        }
        Err(error) => eprintln!("coding-mcp: cannot serialise response: {error}"),
    }
}

async fn write_serialized(stdout: &mut tokio::io::Stdout, serialized: &str) -> io::Result<()> {
    stdout.write_all(serialized.as_bytes()).await?;
    stdout.write_all(b"\n").await?;
    stdout.flush().await
}

type StdinLines = tokio::io::Lines<BufReader<tokio::io::Stdin>>;

async fn serve_stdio() -> io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let server = match Server::new() {
        Ok(server) => Arc::new(server),
        Err(error) => {
            report_initialisation_error(&error, &mut lines).await?;
            return Ok(());
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(serialized) = rx.recv().await {
            if let Err(error) = write_serialized(&mut stdout, &serialized).await {
                eprintln!("coding-mcp: stdout write failed: {error}");
                return Err(error);
            }
        }
        Ok(())
    });
    let input_result = read_requests(&server, &tx, &mut lines).await;
    drop(tx);
    let output_result = match writer.await {
        Ok(result) => result,
        Err(error) => Err(io::Error::other(format!(
            "stdout writer task failed: {error}"
        ))),
    };
    input_result.and(output_result)
}

async fn report_initialisation_error(
    error: &AdapterError,
    lines: &mut StdinLines,
) -> io::Result<()> {
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = rpc_error(
            &Value::Null,
            -32_000,
            format!("adapter initialisation failed: {error}"),
            ErrorClass::InfraTransient,
        );
        let serialized = match serde_json::to_string(&response) {
            Ok(text) => text,
            Err(serialize_error) => {
                eprintln!("coding-mcp: cannot serialise response: {serialize_error}");
                continue;
            }
        };
        write_serialized(&mut stdout, &serialized).await?;
    }
    Ok(())
}

async fn read_requests(
    server: &Arc<Server>,
    tx: &mpsc::UnboundedSender<String>,
    lines: &mut StdinLines,
) -> io::Result<()> {
    let mut in_flight: HashMap<String, AbortHandle> = HashMap::new();
    let read_result: io::Result<()> = loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };
        if line.trim().is_empty() {
            continue;
        }
        in_flight.retain(|_, handle| !handle.is_finished());
        match classify_message(&line) {
            Incoming::Ignore => {}
            Incoming::Invalid(response) => send_value(tx, &response),
            Incoming::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(request_id) = params.get("requestId")
                    && let Some(handle) = in_flight.remove(&id_key(request_id))
                {
                    handle.abort();
                }
            }
            Incoming::Request { id, method, params } => {
                if method == "initialize" {
                    let (new_session, response) = initialize_response(&server.ctx, &id, &params);
                    if let Ok(mut session) = server.session.lock() {
                        *session = new_session;
                    }
                    send_value(tx, &response);
                    continue;
                }
                if tx.is_closed() {
                    break Ok(());
                }
                let key = id_key(&id);
                // A duplicate in-flight request id must not orphan the previous handle:
                // abort the earlier request before tracking the replacement.
                if let Some(previous) = in_flight.remove(&key) {
                    previous.abort();
                }
                let session = server.session();
                let task_server = Arc::clone(server);
                let task_tx = tx.clone();
                let handle = tokio::spawn(async move {
                    let response =
                        handle_request(&task_server.ctx, &method, &id, &params, &session).await;
                    send_value(&task_tx, &response);
                });
                in_flight.insert(key, handle.abort_handle());
            }
        }
    };
    for handle in in_flight.into_values() {
        handle.abort();
    }
    read_result
}

pub(crate) fn rpc_result(id: &Value, result: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub(crate) fn rpc_error(
    id: &Value,
    code: i64,
    message: impl Into<String>,
    class: ErrorClass,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
            "data": {"class": class.as_str()}
        }
    })
}

/// Run the stdio MCP server until stdin closes.
pub async fn run_stdio() -> ExitCode {
    match serve_stdio().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("coding-mcp: stdio error: {error}");
            ExitCode::FAILURE
        }
    }
}
