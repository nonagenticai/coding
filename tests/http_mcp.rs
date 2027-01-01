//! HTTP MCP transport tests (issue #130): a real listener, the Postgres state store and a
//! fail-closed `TEST_DATABASE_URL`. Every test uses a unique tenant, so parallel test binaries
//! sharing one Postgres cannot collide.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;

use coding::mcp::filter::ToolFilter;
use coding::mcp::http::McpHttpConfig;
use coding::{AppState, app, db, openapi};

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

const READ_REPO: &str = "fixture/read";
const TASK_EXTENSION: &str = "io.modelcontextprotocol/tasks";
const TASK_VERSION: &str = "2026-07-28";
const PROTOCOL_HEADER: &str = "mcp-protocol-version";
const UNKNOWN_TASK: &str = "00000000-0000-4000-8000-0000000000ff";

static TENANT_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tenant(label: &str) -> String {
    let seq = TENANT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let pid = std::process::id();
    format!("http-mcp-{label}-{pid}-{seq}-{nanos}")
}

async fn test_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point at a real Postgres: the HTTP MCP tests never skip");
    let pool = db::connect(&url).await.expect("connect TEST_DATABASE_URL");
    db::migrate(&pool).await.expect("migrate TEST_DATABASE_URL");
    pool
}

/// Shared test key root for per-tenant generated keys (tenant ids are unique per test).
fn shared_key_root() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("http-mcp-keys-{}", std::process::id()));
    std::fs::create_dir_all(&path).expect("create shared key root");
    path
}

fn state_with(pool: &PgPool, mcp_http: Option<Arc<McpHttpConfig>>) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: vec![READ_REPO.to_owned()],
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http,
        github_key_root: Some(shared_key_root()),
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

struct Replica {
    base_url: String,
    client: reqwest::Client,
}

impl Replica {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> reqwest::Response {
        let mut builder = self
            .client
            .request(method, format!("{}{path}", self.base_url));
        for &(name, value) in headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = body {
            builder = builder.body(body.to_owned());
        }
        builder.send().await.expect("send request")
    }

    async fn mcp(&self, tenant: &str, body: &Value) -> reqwest::Response {
        let text = body.to_string();
        self.send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&text),
        )
        .await
    }

    async fn mcp_task(&self, tenant: &str, body: &Value) -> reqwest::Response {
        let text = body.to_string();
        self.send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                (PROTOCOL_HEADER, TASK_VERSION),
            ],
            Some(&text),
        )
        .await
    }
}

async fn spawn_replica_with(
    pool: &PgPool,
    tasks_enabled: bool,
    base_url_override: Option<String>,
) -> Replica {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let own_url = format!("http://{addr}");
    let base_url = base_url_override.unwrap_or_else(|| own_url.clone());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let config = McpHttpConfig::new(
        client.clone(),
        base_url,
        Duration::from_millis(10),
        tasks_enabled,
        600_000,
        ToolFilter::all(),
    );
    let state = state_with(pool, Some(Arc::new(config)));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app(state)).await;
    });
    Replica {
        base_url: own_url,
        client,
    }
}

async fn spawn_replica(pool: &PgPool, tasks_enabled: bool) -> Replica {
    spawn_replica_with(pool, tasks_enabled, None).await
}

async fn spawn_disabled(pool: &PgPool) -> Replica {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let state = state_with(pool, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app(state)).await;
    });
    Replica {
        base_url: format!("http://{addr}"),
        client,
    }
}

async fn body_text(response: reqwest::Response) -> String {
    response.text().await.expect("response body")
}

/// A syntactically valid `ping` request whose JSON body is over the MCP body cap (the workspace
/// request cap plus 2 MiB of JSON-RPC envelope slack).
fn oversized_ping() -> String {
    let pad = "a".repeat(coding::limits::MAX_WORKSPACE_REQUEST_BYTES + 2 * 1024 * 1024);
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"pad":"{pad}"}}}}"#)
}

async fn body_json(response: reqwest::Response) -> Value {
    let text = body_text(response).await;
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("not JSON ({error}): {text}"))
}

/// The `/health` body every replica serves: status plus the build identity.
fn health_body() -> Value {
    json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "build": coding::BUILD_STAMP,
    })
}

fn assert_rpc_result(response: &Value) -> &Value {
    response
        .get("result")
        .unwrap_or_else(|| panic!("expected result: {response}"))
}

fn assert_rpc_error(response: &Value, code: i64) -> &Value {
    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("expected error: {response}"));
    assert_eq!(error["code"], json!(code), "{response}");
    error
}

fn tool_result(response: &Value) -> &Value {
    assert_rpc_result(response)
}

fn tool_error_structured(response: &Value) -> &Value {
    let result = tool_result(response);
    assert_eq!(result["isError"], json!(true), "{response}");
    &result["structuredContent"]["error"]
}

fn meta_value(version: &str, tasks: bool) -> Value {
    let mut meta = serde_json::Map::new();
    meta.insert(
        "io.modelcontextprotocol/protocolVersion".to_owned(),
        json!(version),
    );
    if tasks {
        meta.insert(
            "io.modelcontextprotocol/clientCapabilities".to_owned(),
            json!({"extensions": {TASK_EXTENSION: {}}}),
        );
    }
    Value::Object(meta)
}

fn request_with_meta(
    id: u64,
    method: &str,
    mut params: Value,
    version: &str,
    tasks: bool,
) -> Value {
    if let Some(object) = params.as_object_mut() {
        object.insert("_meta".to_owned(), meta_value(version, tasks));
    } else {
        params = json!({"_meta": meta_value(version, tasks)});
    }
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn task_call(id: u64, method: &str, params: Value) -> Value {
    request_with_meta(id, method, params, TASK_VERSION, true)
}

fn initialize_body(id: u64, version: &str, declare_tasks: bool) -> Value {
    let capabilities = if declare_tasks {
        json!({"extensions": {TASK_EXTENSION: {}}})
    } else {
        json!({})
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": capabilities,
            "clientInfo": {"name": "http-mcp-test", "version": "1"}
        }
    })
}

fn command_job_arguments(idempotency_key: Option<&str>) -> Value {
    let mut arguments = json!({
        "kind": "command",
        "input": {
            "source": {"kind": "inline", "files": [{"path": "main.rs", "text": "fn main() {}"}]},
            "command": {"argv": ["cargo", "metadata"]}
        }
    });
    if let Some(key) = idempotency_key {
        arguments["idempotency_key"] = json!(key);
    }
    arguments
}

async fn submit_task_job(replica: &Replica, tenant: &str, idempotency_key: Option<&str>) -> String {
    let body = task_call(
        10,
        "tools/call",
        json!({
            "name": "job_submit",
            "arguments": command_job_arguments(idempotency_key)
        }),
    );
    let response = replica.mcp_task(tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let result = assert_rpc_result(&value);
    assert_eq!(result["resultType"], "task", "{value}");
    assert_eq!(result["status"], "working", "{value}");
    assert_eq!(result["ttlMs"], json!(600_000), "{value}");
    assert_eq!(result["pollIntervalMs"], json!(10), "{value}");
    result["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("taskId missing: {value}"))
        .to_owned()
}

async fn tasks_get(replica: &Replica, tenant: &str, task_id: &str) -> Value {
    let body = task_call(11, "tasks/get", json!({"taskId": task_id}));
    let response = replica.mcp_task(tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    body_json(response).await
}

async fn mark_job_succeeded(pool: &PgPool, tenant: &str, job_id: &str) {
    sqlx::query(
        "UPDATE jobs SET status = 'succeeded', finished_at = now() WHERE tenant_id = $1 AND id::text = $2",
    )
    .bind(tenant)
    .bind(job_id)
    .execute(pool)
    .await
    .expect("mark job succeeded");
}

async fn mark_job_failed(pool: &PgPool, tenant: &str, job_id: &str, message: &str) {
    let error = json!({"code": "code_failed", "message": message, "retryable": false});
    sqlx::query(
        "UPDATE jobs SET status = 'failed', finished_at = now(), error = $3 WHERE tenant_id = $1 AND id::text = $2",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(error)
    .execute(pool)
    .await
    .expect("mark job failed");
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. initialize
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn initialize_advertises_tools_and_tasks_only_when_negotiated() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("init");

    let response = replica
        .mcp_task(&tenant, &initialize_body(1, TASK_VERSION, true))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    assert!(
        response.headers().get("mcp-session-id").is_none(),
        "stateless transport must not issue a session id"
    );
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = body_json(response).await;
    let result = assert_rpc_result(&body);
    assert_eq!(result["protocolVersion"], TASK_VERSION);
    assert_eq!(result["capabilities"]["tools"]["listChanged"], json!(false));
    assert_eq!(
        result["capabilities"]["extensions"][TASK_EXTENSION],
        json!({})
    );
    assert_eq!(result["serverInfo"]["name"], "coding-mcp");
    assert_eq!(result["serverInfo"]["version"], coding::BUILD_VERSION);

    // Older version: no tasks extension, even though the client declared it.
    let older = replica
        .mcp(&tenant, &initialize_body(2, "2025-06-18", true))
        .await;
    assert_eq!(older.status().as_u16(), 200);
    let older = body_json(older).await;
    let result = assert_rpc_result(&older);
    assert_eq!(result["protocolVersion"], "2025-06-18");
    assert!(
        result["capabilities"].get("extensions").is_none(),
        "{older}"
    );

    // Second call at 2026-07-28 without the declared extension: independent of the first call.
    let plain = replica
        .mcp(&tenant, &initialize_body(3, TASK_VERSION, false))
        .await;
    assert_eq!(plain.status().as_u16(), 200);
    let plain = body_json(plain).await;
    let result = assert_rpc_result(&plain);
    assert_eq!(result["protocolVersion"], TASK_VERSION);
    assert!(
        result["capabilities"].get("extensions").is_none(),
        "{plain}"
    );
}

/// Every `/mcp` response — success and every error path, plus the disabled 404 and the 405 —
/// carries `x-coding-build` naming the build that served it, so a client identifies the
/// deployed commit from headers alone.
#[tokio::test]
async fn every_mcp_response_carries_the_build_header() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("build-header");
    let header = |response: &reqwest::Response| {
        response
            .headers()
            .get("x-coding-build")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };

    let ok = replica
        .mcp(&tenant, &initialize_body(1, TASK_VERSION, true))
        .await;
    assert_eq!(ok.status().as_u16(), 200);
    assert_eq!(header(&ok).as_deref(), Some(coding::BUILD_VERSION));

    // 415 wrong content type.
    let unsupported = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "text/plain"),
            ],
            Some("{}"),
        )
        .await;
    assert_eq!(unsupported.status().as_u16(), 415);
    assert_eq!(header(&unsupported).as_deref(), Some(coding::BUILD_VERSION));

    // 400 unknown tool-filter token.
    let bad_filter = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("x-coding-mcp-tools", "bogus"),
            ],
            Some(&initialize_body(2, TASK_VERSION, false).to_string()),
        )
        .await;
    assert_eq!(bad_filter.status().as_u16(), 400);
    assert_eq!(header(&bad_filter).as_deref(), Some(coding::BUILD_VERSION));

    // 405 wrong method.
    let method = replica
        .send(
            reqwest::Method::GET,
            "/mcp",
            &[("x-tenant-id", tenant.as_str())],
            None,
        )
        .await;
    assert_eq!(method.status().as_u16(), 405);
    assert_eq!(header(&method).as_deref(), Some(coding::BUILD_VERSION));

    // 404 when the HTTP transport is disabled.
    let disabled = spawn_disabled(&pool).await;
    let off = disabled
        .mcp(&tenant, &initialize_body(3, TASK_VERSION, false))
        .await;
    assert_eq!(off.status().as_u16(), 404);
    assert_eq!(header(&off).as_deref(), Some(coding::BUILD_VERSION));
}

// The deployed endpoint's shape: a client that sends no `MCP-Protocol-Version` header and proposes
// a revision the server does not serve is a legacy peer. Answering it with the modern revision is
// what makes such a client reject the handshake, so the fallback stays legacy-era here too. With
// no header the header/param agreement check does not apply, so both cases reach the shared
// `initialize` fallback.
#[tokio::test]
async fn initialize_fallback_is_legacy_era_without_a_protocol_header() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("init-fallback");

    // Unrecognised revision.
    let unknown = replica
        .mcp(&tenant, &initialize_body(1, "1999-01-01", true))
        .await;
    assert_eq!(unknown.status().as_u16(), 200);
    let unknown = body_json(unknown).await;
    let result = assert_rpc_result(&unknown);
    let answered = result["protocolVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("protocolVersion missing: {unknown}"));
    assert_eq!(answered, "2025-11-25");
    assert_ne!(answered, TASK_VERSION);
    assert!(answered < TASK_VERSION, "{answered}");
    assert!(
        result["capabilities"].get("extensions").is_none(),
        "{unknown}"
    );

    // No `protocolVersion` at all: the same legacy peer.
    let missing = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": {
            "capabilities": {"extensions": {TASK_EXTENSION: {}}},
            "clientInfo": {"name": "http-mcp-test", "version": "1"}
        }
    });
    let absent = replica.mcp(&tenant, &missing).await;
    assert_eq!(absent.status().as_u16(), 200);
    let absent = body_json(absent).await;
    let result = assert_rpc_result(&absent);
    let answered = result["protocolVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("protocolVersion missing: {absent}"));
    assert_eq!(answered, "2025-11-25");
    assert_ne!(answered, TASK_VERSION);
    assert!(answered < TASK_VERSION, "{answered}");
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. tools/list
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tools_list_matches_stdio_and_marks_the_sixteen_task_tools() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("list");
    let body = task_call(1, "tools/list", json!({}));
    let response = replica.mcp_task(&tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let result = assert_rpc_result(&value);
    let tools = result["tools"].as_array().expect("tools array");
    assert_eq!(
        tools.len(),
        52 + coding::action_catalog::catalog().actions.len()
    );
    let mut marked = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let execution = tool.get("execution");
        if let Some(execution) = execution {
            assert_eq!(execution["taskSupport"], "optional", "{name}");
            marked.insert(name.to_owned());
        }
    }
    let expected: BTreeSet<String> = [
        "job_submit",
        "run_check",
        "run_test",
        "run_lint",
        "run_build",
        "run_format",
        "run_lock",
        "run_evaluate",
        "run_scan",
        "run_analyze",
        "run_upgrade",
        "run_report",
        "run_parity",
        "deliver",
        "create_repo",
        "job_apply_files",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(marked, expected);
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. sync tools/call and loopback header hygiene
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tool_filter_header_scopes_the_live_surface_to_exact_actions() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, false).await;
    let tenant = unique_tenant("filter");
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                (
                    "x-coding-mcp-tools",
                    "fixed,git.commit,action:github.gateway.pulls_create",
                ),
            ],
            Some(&body),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let result = assert_rpc_result(&value);
    let tools = result["tools"].as_array().expect("tools array");
    let names: BTreeSet<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(tools.len(), 54);
    assert!(names.contains("workspace_open"), "{names:?}");
    assert!(names.contains("coding_action_git_commit"), "{names:?}");
    assert!(
        names.contains("coding_action_github_gateway_pulls_create"),
        "{names:?}"
    );
    assert!(!names.contains("coding_action_git_push"), "{names:?}");
    assert!(
        !names.contains("coding_action_workspace_create"),
        "{names:?}"
    );

    // A filtered-out tool is refused by tools/call before any loopback request.
    let call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "coding_action_git_push",
            "arguments": {"workspace_id": "w"}
        }
    })
    .to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                (
                    "x-coding-mcp-tools",
                    "fixed,git.commit,action:github.gateway.pulls_create",
                ),
            ],
            Some(&call),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let error = tool_error_structured(&value);
    assert_eq!(error["class"], json!("unsupported"), "{error}");

    // An unknown action token is a 400 -32602 JSON-RPC error.
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("x-coding-mcp-tools", "fixed,action:git.nope"),
            ],
            Some(&body),
        )
        .await;
    assert_eq!(response.status().as_u16(), 400);
    let value = body_json(response).await;
    let rpc_error = assert_rpc_error(&value, -32_602);
    let message = rpc_error["message"].as_str().expect("message");
    assert!(message.contains("unknown token"), "{message}");
}

#[tokio::test]
async fn sync_tools_call_runs_against_the_callers_tenant() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, false).await;
    let tenant = unique_tenant("sync");
    // Strict tenant-scoped job creation needs the tenant's own active rows.
    let key_root = shared_key_root();
    let key_ref = tenant_seed::write_test_key(&key_root, &tenant, "private-key.pem");
    tenant_seed::seed_tenant_app(&pool, &tenant, "1", "2", &key_ref).await;
    tenant_seed::seed_tenant_allowlists(&pool, &tenant, &[READ_REPO], &[], None, &[]).await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "job_submit",
            "arguments": {
                "kind": "repo_tree",
                "input": {"read": {"repo": READ_REPO, "ref": "main"}}
            }
        }
    });
    let response = replica.mcp(&tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let result = tool_result(&value);
    assert_eq!(result["isError"], json!(false), "{value}");
    let job = &result["structuredContent"];
    assert_eq!(job["kind"], "repo_tree", "{value}");
    assert_eq!(job["status"], "queued", "{value}");
    assert!(job["id"].as_str().is_some(), "{value}");
    assert!(result.get("resultType").is_none(), "{value}");
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE tenant_id = $1 AND kind = $2")
            .bind(&tenant)
            .bind("repo_tree")
            .fetch_one(&pool)
            .await
            .expect("count jobs");
    assert_eq!(rows, 1);
    tenant_seed::cleanup_config(&pool, &tenant).await;
}

#[derive(Clone, Default)]
struct Spy {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    headers: BTreeMap<String, String>,
}

async fn spy_handler(State(spy): State<Spy>, request: Request) -> Response {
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
    let _ = axum::body::to_bytes(request.into_body(), 1024 * 1024).await;
    spy.requests
        .lock()
        .expect("spy lock")
        .push(RecordedRequest { path, headers });
    (
        StatusCode::ACCEPTED,
        axum::Json(json!({
            "id": "00000000-0000-4000-8000-0000000000aa",
            "kind": "command",
            "status": "queued",
            "timings": {"queued_at": "2026-12-17T10:00:00Z"}
        })),
    )
        .into_response()
}

async fn spawn_spy() -> (Spy, String) {
    let spy = Spy::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind spy");
    let addr = listener.local_addr().expect("spy addr");
    let router = Router::new().fallback(spy_handler).with_state(spy.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (spy, format!("http://{addr}"))
}

#[tokio::test]
async fn loopback_forwards_only_the_inbound_tenant() {
    let pool = test_pool().await;
    let (spy, spy_url) = spawn_spy().await;
    let replica = spawn_replica_with(&pool, true, Some(spy_url)).await;
    let tenant = unique_tenant("spy");
    let body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "job_submit", "arguments": command_job_arguments(None)}
    });
    let text = body.to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("authorization", "Bearer inbound-secret"),
                ("cookie", "session=abc"),
                ("mcp-session-id", "client-supplied"),
            ],
            Some(&text),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        tool_result(&value)["structuredContent"]["id"],
        "00000000-0000-4000-8000-0000000000aa"
    );
    let requests = spy.requests.lock().expect("spy lock").clone();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.path, "/api/jobs");
    assert_eq!(
        request.headers.get("x-tenant-id").map(String::as_str),
        Some(tenant.as_str())
    );
    assert!(
        !request.headers.contains_key("authorization"),
        "loopback leaked Authorization: {:?}",
        request.headers
    );
    assert!(!request.headers.contains_key("cookie"));
    assert!(
        request.headers.keys().all(|name| !name.starts_with("mcp-")),
        "loopback leaked MCP headers: {:?}",
        request.headers
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4-7. tasks extension
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn task_augmented_call_returns_handle_and_records_the_task() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("task-create");
    let task_id = submit_task_job(&replica, &tenant, None).await;
    let row: (String, String, i64) = sqlx::query_as(
        "SELECT tool, created_at, ttl_ms FROM mcp_tasks WHERE tenant_id = $1 AND task_id = $2",
    )
    .bind(&tenant)
    .bind(&task_id)
    .fetch_one(&pool)
    .await
    .expect("mcp_tasks row");
    assert_eq!(row.0, "job_submit");
    assert_ne!(row.1, "");
    assert_eq!(row.2, 600_000);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one lifecycle test covers working, succeeded and failed.
async fn tasks_get_projects_working_completed_and_failed_jobs() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("task-get");

    let task_id = submit_task_job(&replica, &tenant, Some("succeed-case")).await;
    let working = tasks_get(&replica, &tenant, &task_id).await;
    let result = assert_rpc_result(&working);
    assert_eq!(result["taskId"], task_id.as_str());
    assert_eq!(result["status"], "working", "{working}");
    assert_eq!(result["resultType"], "complete");
    assert!(result.get("result").is_none(), "{working}");

    mark_job_succeeded(&pool, &tenant, &task_id).await;
    let completed = tasks_get(&replica, &tenant, &task_id).await;
    let result = assert_rpc_result(&completed);
    assert_eq!(result["status"], "completed", "{completed}");
    let embedded = &result["result"];
    assert_eq!(embedded["isError"], json!(false), "{completed}");
    assert_eq!(embedded["structuredContent"]["id"], task_id.as_str());

    let failed_id = submit_task_job(&replica, &tenant, Some("fail-case")).await;
    mark_job_failed(&pool, &tenant, &failed_id, "boom").await;
    let failed = tasks_get(&replica, &tenant, &failed_id).await;
    let result = assert_rpc_result(&failed);
    assert_eq!(result["status"], "completed", "{failed}");
    let embedded = &result["result"];
    assert_eq!(embedded["isError"], json!(true), "{failed}");
    assert_eq!(embedded["structuredContent"]["error"]["message"], "boom");
}

#[tokio::test]
async fn tasks_cancel_acknowledges_and_rejects_unknown_ids() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("task-cancel");
    let task_id = submit_task_job(&replica, &tenant, None).await;
    let body = task_call(12, "tasks/cancel", json!({"taskId": task_id}));
    let response = replica.mcp_task(&tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_result(&value),
        &json!({"resultType": "complete"})
    );
    let status: String =
        sqlx::query_scalar("SELECT status FROM jobs WHERE tenant_id = $1 AND id::text = $2")
            .bind(&tenant)
            .bind(&task_id)
            .fetch_one(&pool)
            .await
            .expect("job status");
    assert_eq!(status, "cancelled");

    let unknown = task_call(13, "tasks/cancel", json!({"taskId": UNKNOWN_TASK}));
    let response = replica.mcp_task(&tenant, &unknown).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_error(&value, -32_602)["message"],
        "task not found"
    );
}

#[tokio::test]
async fn tasks_require_client_capability_and_server_enablement() {
    let pool = test_pool().await;
    let enabled = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("task-gates");
    let task_id = submit_task_job(&enabled, &tenant, None).await;

    // 2026-07-28 without the declared tasks extension: capability missing.
    let body = request_with_meta(
        14,
        "tasks/get",
        json!({"taskId": task_id}),
        TASK_VERSION,
        false,
    );
    let response = enabled.mcp_task(&tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(assert_rpc_error(&value, -32_021)["code"], -32_021);

    // Server tasks disabled: method not found even when the client declares the extension.
    let disabled = spawn_replica(&pool, false).await;
    let body = task_call(15, "tasks/get", json!({"taskId": task_id}));
    let response = disabled.mcp_task(&tenant, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(assert_rpc_error(&value, -32_601)["message"], "tasks/get");
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. tenant isolation
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one isolation test asserts tasks, jobs and aliases.
async fn tenants_are_isolated_for_tasks_jobs_and_aliases() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant_a = unique_tenant("iso-a");
    let tenant_b = unique_tenant("iso-b");
    let task_id = submit_task_job(&replica, &tenant_a, None).await;

    let body = task_call(20, "tasks/get", json!({"taskId": task_id}));
    let response = replica.mcp_task(&tenant_b, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_error(&value, -32_602)["message"],
        "task not found"
    );

    let body = task_call(21, "tasks/cancel", json!({"taskId": task_id}));
    let response = replica.mcp_task(&tenant_b, &body).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_error(&value, -32_602)["message"],
        "task not found"
    );

    // A's job is visible to A and not to B through the loopback API.
    let job_status = json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {"name": "job_status", "arguments": {"job": task_id}}
    });
    let response = replica.mcp(&tenant_a, &job_status).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(tool_result(&value)["isError"], json!(false), "{value}");
    let response = replica.mcp(&tenant_b, &job_status).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        tool_error_structured(&value)["class"],
        "not_found",
        "{value}"
    );

    // A's alias is invisible to B.
    let open = json!({
        "jsonrpc": "2.0",
        "id": 23,
        "method": "tools/call",
        "params": {
            "name": "workspace_open",
            "arguments": {"from": {"kind": "empty"}, "alias": "shared-alias"}
        }
    });
    let response = replica.mcp(&tenant_a, &open).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(tool_result(&value)["isError"], json!(false), "{value}");
    let aliases_a: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mcp_aliases WHERE tenant_id = $1")
            .bind(&tenant_a)
            .fetch_one(&pool)
            .await
            .expect("aliases a");
    let aliases_b: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mcp_aliases WHERE tenant_id = $1")
            .bind(&tenant_b)
            .fetch_one(&pool)
            .await
            .expect("aliases b");
    assert_eq!(aliases_a, 1);
    assert_eq!(aliases_b, 0);

    // B cannot resolve A's alias.
    let use_alias = json!({
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/call",
        "params": {"name": "workspace_use", "arguments": {"workspace": "shared-alias"}}
    });
    let response = replica.mcp(&tenant_b, &use_alias).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(tool_result(&value)["isError"], json!(true), "{value}");
}

// ─────────────────────────────────────────────────────────────────────────────
// 9-11. flag, notifications, methods
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn disabled_flag_returns_404_for_every_method() {
    let pool = test_pool().await;
    let replica = spawn_disabled(&pool).await;
    let tenant = unique_tenant("off");
    let body = initialize_body(1, TASK_VERSION, true).to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&body),
        )
        .await;
    assert_eq!(response.status().as_u16(), 404);
    assert_eq!(body_text(response).await, "");

    let response = replica
        .send(
            reqwest::Method::GET,
            "/mcp",
            &[("x-tenant-id", tenant.as_str())],
            None,
        )
        .await;
    assert_eq!(response.status().as_u16(), 404);
    assert_eq!(body_text(response).await, "");

    // An oversized body is still a 404 when the flag is off: the flag check precedes body limits.
    let oversized = oversized_ping();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&oversized),
        )
        .await;
    assert_eq!(response.status().as_u16(), 404);
    assert_eq!(body_text(response).await, "");

    let health = replica
        .send(reqwest::Method::GET, "/api/health", &[], None)
        .await;
    assert_eq!(health.status().as_u16(), 200);
    assert_eq!(body_json(health).await, health_body());
}

#[tokio::test]
async fn notifications_are_accepted_with_202_and_an_empty_body() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("notify");
    for body in [
        json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}),
    ] {
        let response = replica.mcp(&tenant, &body).await;
        assert_eq!(response.status().as_u16(), 202, "{body}");
        assert!(body_text(response).await.is_empty(), "{body}");
    }
}

#[tokio::test]
async fn get_delete_and_options_are_405_with_allow_post() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("methods");
    for method in [
        reqwest::Method::GET,
        reqwest::Method::DELETE,
        reqwest::Method::OPTIONS,
    ] {
        let response = replica
            .send(
                method.clone(),
                "/mcp",
                &[("x-tenant-id", tenant.as_str())],
                None,
            )
            .await;
        assert_eq!(response.status().as_u16(), 405, "{method}");
        assert_eq!(
            response
                .headers()
                .get("allow")
                .and_then(|value| value.to_str().ok()),
            Some("POST"),
            "{method}"
        );
        assert!(body_text(response).await.is_empty(), "{method}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 12-14. HTTP framing and JSON-RPC validation
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one table covers content-type, accept and body errors.
async fn http_framing_and_json_validation_gates() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("framing");
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}).to_string();

    // Content-Type: missing and wrong are 415.
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("accept", "application/json"),
            ],
            Some(&ping),
        )
        .await;
    assert_eq!(response.status().as_u16(), 415);
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "text/plain"),
                ("accept", "application/json"),
            ],
            Some(&ping),
        )
        .await;
    assert_eq!(response.status().as_u16(), 415);

    // Accept: text/plain and text/event-stream alone are 406; json and both are 200.
    for accept in ["text/plain", "text/event-stream"] {
        let response = replica
            .send(
                reqwest::Method::POST,
                "/mcp",
                &[
                    ("x-tenant-id", tenant.as_str()),
                    ("content-type", "application/json"),
                    ("accept", accept),
                ],
                Some(&ping),
            )
            .await;
        assert_eq!(response.status().as_u16(), 406, "{accept}");
    }
    for accept in ["application/json", "application/json, text/event-stream"] {
        let response = replica
            .send(
                reqwest::Method::POST,
                "/mcp",
                &[
                    ("x-tenant-id", tenant.as_str()),
                    ("content-type", "application/json"),
                    ("accept", accept),
                ],
                Some(&ping),
            )
            .await;
        assert_eq!(response.status().as_u16(), 200, "{accept}");
        let value = body_json(response).await;
        assert_eq!(assert_rpc_result(&value), &json!({}));
    }
    // No Accept header at all is acceptable.
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
            ],
            Some(&ping),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);

    // Non-object JSON is 400 -32600; malformed JSON is 400 -32700; a batch is 400 -32600.
    let not_object = json!("not an object");
    let response = replica.mcp(&tenant, &not_object).await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_600),
        &json!({"code": -32600, "message": "request must be a JSON object", "data": {"class": "invalid_argument"}})
    );
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some("{not json"),
        )
        .await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_700)["message"],
        "parse error"
    );
    let batch = json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]);
    let response = replica.mcp(&tenant, &batch).await;
    assert_eq!(response.status().as_u16(), 400);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_error(&value, -32_600)["message"],
        "batch requests are not supported"
    );

    // A JSON object with no id and no method, or a wrong jsonrpc, is an invalid request (400),
    // never a notification (202).
    let no_method = json!({"jsonrpc": "2.0"});
    let response = replica.mcp(&tenant, &no_method).await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_600)["message"],
        "missing method"
    );
    let wrong_jsonrpc = json!({"method": "notifications/initialized"});
    let response = replica.mcp(&tenant, &wrong_jsonrpc).await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_600)["message"],
        "jsonrpc must be 2.0"
    );
}

#[tokio::test]
async fn oversized_body_is_413() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("oversized");
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&oversized_ping()),
        )
        .await;
    assert_eq!(response.status().as_u16(), 413);
}

#[tokio::test]
async fn http_transport_rejects_local_filesystem_sources() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("local-off");

    let open = json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "workspace_open",
            "arguments": {"from": {"kind": "local", "dir": "."}, "alias": "local-http"}
        }
    });
    let response = replica.mcp(&tenant, &open).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let error = tool_error_structured(&value);
    assert_eq!(error["class"], "unsupported", "{value}");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| message.contains("HTTP MCP transport")),
        "{value}"
    );

    let upload = json!({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "tools/call",
        "params": {"name": "source_upload", "arguments": {"dir": "."}}
    });
    let response = replica.mcp(&tenant, &upload).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let error = tool_error_structured(&value);
    assert_eq!(error["class"], "unsupported", "{value}");

    let sources: i64 = sqlx::query_scalar("SELECT count(*) FROM sources WHERE tenant_id = $1")
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("count sources");
    assert_eq!(
        sources, 0,
        "HTTP caller must not read or upload the service cwd"
    );
    let aliases: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_aliases WHERE tenant_id = $1")
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("count aliases");
    assert_eq!(aliases, 0);
}

#[tokio::test]
async fn protocol_versions_and_metadata_are_validated() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("version");

    // Unknown protocol header → -32022 UnsupportedProtocolVersionError (not -32600).
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}).to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                (PROTOCOL_HEADER, "1999-01-01"),
            ],
            Some(&ping),
        )
        .await;
    assert_eq!(response.status().as_u16(), 400);
    let body = body_json(response).await;
    let error = assert_rpc_error(&body, -32_022);
    assert_eq!(error["data"]["requested"], json!("1999-01-01"));
    assert!(
        error["data"]["supported"]
            .as_array()
            .unwrap()
            .contains(&json!("2026-07-28"))
    );

    // initialize header mismatch.
    let init = initialize_body(2, "2025-06-18", false).to_string();
    let response = replica
        .send(
            reqwest::Method::POST,
            "/mcp",
            &[
                ("x-tenant-id", tenant.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                (PROTOCOL_HEADER, TASK_VERSION),
            ],
            Some(&init),
        )
        .await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_600)["code"],
        -32_600
    );

    // _meta version disagrees with the header.
    let mismatched = request_with_meta(3, "ping", json!({}), "2025-06-18", true);
    let response = replica.mcp_task(&tenant, &mismatched).await;
    assert_eq!(response.status().as_u16(), 400);
    assert_eq!(
        assert_rpc_error(&body_json(response).await, -32_600)["code"],
        -32_600
    );

    // Absent _meta and header: legacy 2025-03-26, synchronous tools/call (no task handle).
    let legacy = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "job_submit",
            "arguments": command_job_arguments(Some("legacy-sync"))
        }
    });
    let response = replica.mcp(&tenant, &legacy).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    let result = tool_result(&value);
    assert_eq!(result["isError"], json!(false), "{value}");
    assert!(result.get("resultType").is_none(), "{value}");
    assert!(
        result["structuredContent"]["id"].as_str().is_some(),
        "{value}"
    );
}

#[tokio::test]
async fn unknown_methods_and_bad_tool_calls_are_jsonrpc_errors_with_200() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("methods-rpc");
    for method in ["tasks/list", "tasks/result"] {
        let body = task_call(5, method, json!({}));
        let response = replica.mcp_task(&tenant, &body).await;
        assert_eq!(response.status().as_u16(), 200, "{method}");
        let value = body_json(response).await;
        assert_eq!(
            assert_rpc_error(&value, -32_601)["code"],
            -32_601,
            "{method}"
        );
    }
    let missing_name = task_call(6, "tools/call", json!({"arguments": {}}));
    let response = replica.mcp_task(&tenant, &missing_name).await;
    assert_eq!(response.status().as_u16(), 200);
    let value = body_json(response).await;
    assert_eq!(
        assert_rpc_error(&value, -32_602)["message"],
        "tools/call requires params.name"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 15-16. replicas and regressions
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn two_replicas_share_the_postgres_task_store() {
    let pool = test_pool().await;
    let replica_a = spawn_replica(&pool, true).await;
    let replica_b = spawn_replica(&pool, true).await;
    let tenant = unique_tenant("replicas");
    let task_id = submit_task_job(&replica_a, &tenant, None).await;
    let value = tasks_get(&replica_b, &tenant, &task_id).await;
    let result = assert_rpc_result(&value);
    assert_eq!(result["taskId"], task_id.as_str());
    assert_eq!(result["status"], "working", "{value}");
    assert_eq!(result["pollIntervalMs"], json!(10));
}

#[tokio::test]
async fn existing_api_routes_and_openapi_are_unchanged() {
    let pool = test_pool().await;
    let replica = spawn_replica(&pool, true).await;
    let health = replica
        .send(reqwest::Method::GET, "/api/health", &[], None)
        .await;
    assert_eq!(health.status().as_u16(), 200);
    assert_eq!(body_json(health).await, health_body());

    let spec = serde_json::to_value(openapi()).expect("openapi json");
    assert!(
        spec["paths"].get("/mcp").is_none(),
        "raw /mcp must not enter the DTO OpenAPI document"
    );
    for (path, method) in [
        ("/health", "get"),
        ("/api/health", "get"),
        ("/api/jobs", "post"),
        ("/api/jobs/status", "post"),
        ("/api/workspaces", "post"),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "missing {method} {path} in OpenAPI"
        );
    }
}
