//! End-to-end tests for MCP tasks (SEP-2663 `io.modelcontextprotocol/tasks`) on `coding-mcp`,
//! against the mock coding HTTP server: negotiation, task-augmented calls, `tasks/get`,
//! `tasks/cancel`, concurrency, TTL/expiry, journal tenant scoping and idempotency.
//!
//! One test (or group) per acceptance scenario MCPT.1–MCPT.8 from issue #128.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Map, Value, json};

#[path = "support/mcp.rs"]
mod mcp;
use mcp::{
    Harness, Mock, TASK_EXTENSION, TASK_PROTOCOL_VERSION, WS, error_reply, meta, spawn_mock,
    temp_journal,
};

const JOB_SUBMIT: &str = "00000000-0000-4000-8000-000000000001";
const JOB_GATE: &str = "00000000-0000-4000-8000-000000000002";
const JOB_REPO: &str = "00000000-0000-4000-8000-000000000003";
const JOB_ABSENT: &str = "00000000-0000-4000-8000-0000000000ff";

// Timestamps in the far future keep every non-expiry test independent of the wall clock.
const Q: &str = "2999-01-01T00:00:00Z";
const S: &str = "2999-01-01T00:00:05Z";
const F: &str = "2999-01-01T00:00:09Z";

const TASKS_ENV: &[(&str, &str)] = &[("CODING_MCP_TASKS", "1")];

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::needless_pass_by_value)] // reason: call sites pass json! literals as the timings object.
fn job_at(id: &str, kind: &str, status: &str, timings: Value) -> Value {
    json!({
        "id": id,
        "kind": kind,
        "status": status,
        "timings": timings
    })
}

async fn initialize(client: &mut Harness, version: &str, declare_tasks: bool) -> Value {
    let capabilities = if declare_tasks {
        let mut extensions = Map::new();
        extensions.insert(TASK_EXTENSION.to_owned(), json!({}));
        json!({"extensions": extensions})
    } else {
        json!({})
    };
    let init = client
        .request(
            "initialize",
            json!({
                "protocolVersion": version,
                "capabilities": capabilities,
                "clientInfo": {"name": "test", "version": "1"}
            }),
        )
        .await;
    client.notify("notifications/initialized", json!({})).await;
    init
}

fn assert_task_not_found(response: &Value) {
    assert_eq!(response["error"]["code"], -32_602, "{response}");
    assert_eq!(response["error"]["message"], "task not found", "{response}");
    assert!(response["error"].get("data").is_none(), "{response}");
}

fn assert_missing_capability(response: &Value) {
    assert_eq!(response["error"]["code"], -32_021, "{response}");
    assert_eq!(
        response["error"]["message"], "Missing required client capability",
        "{response}"
    );
    let extensions = &response["error"]["data"]["requiredCapabilities"]["extensions"];
    assert_eq!(
        extensions
            .get(TASK_EXTENSION)
            .and_then(Value::as_object)
            .map(Map::len),
        Some(0),
        "{response}"
    );
    assert_eq!(extensions.as_object().map(Map::len), Some(1), "{response}");
}

fn assert_method_not_found(response: &Value, method: &str) {
    assert_eq!(response["error"]["code"], -32_601, "{response}");
    assert_eq!(response["error"]["message"], method, "{response}");
    assert!(response["error"].get("data").is_none(), "{response}");
}

fn assert_task_handle(
    result: &Value,
    task_id: &str,
    ttl_ms: u64,
    created_at: &str,
    last_updated_at: &str,
) {
    assert_eq!(result["resultType"], "task", "{result}");
    assert_eq!(result["taskId"], task_id, "{result}");
    assert_eq!(result["status"], "working", "{result}");
    assert_eq!(result["createdAt"], created_at, "{result}");
    assert_eq!(result["lastUpdatedAt"], last_updated_at, "{result}");
    assert_eq!(result["ttlMs"], json!(ttl_ms), "{result}");
    assert_eq!(result["pollIntervalMs"], json!(10), "{result}");
    assert!(result.get("result").is_none(), "{result}");
    assert!(result.get("statusMessage").is_none(), "{result}");
    assert!(result.get("task").is_none(), "{result}");
}

fn expected_tool_ok(value: &Value) -> Value {
    json!({
        "content": [{"type": "text", "text": serde_json::to_string(value).expect("serialize")}],
        "structuredContent": value,
        "isError": false
    })
}

fn expected_tool_error(error: &Value) -> Value {
    let structured = json!({"error": error});
    json!({
        "content": [{"type": "text", "text": serde_json::to_string(&structured).expect("serialize")}],
        "structuredContent": structured,
        "isError": true
    })
}

/// Read the journal text, treating an absent file as an empty journal: the adapter opens the
/// journal lazily on its first append, so read-only journeys never create it.
fn journal_text(journal: &Path) -> String {
    match std::fs::read_to_string(journal) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("journal {}: {error}", journal.display()),
    }
}

fn journal_task_lines(journal: &Path) -> Vec<Value> {
    let text = journal_text(journal);
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("journal line JSON"))
        .filter(|value| value["type"] == "task")
        .collect()
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index =
        |value: u32| -> char { char::from(TABLE[usize::try_from(value & 0x3f).unwrap_or(0)]) };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk.first().copied().unwrap_or(0));
        let second = u32::from(chunk.get(1).copied().unwrap_or(0));
        let third = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (first << 16) | (second << 8) | third;
        out.push(index(triple >> 18));
        out.push(index(triple >> 12));
        out.push(if chunk.len() > 1 {
            index(triple >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { index(triple) } else { '=' });
    }
    out
}

fn gzip_base64(data: &[u8]) -> String {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write");
    let compressed = encoder.finish().expect("gzip finish");
    base64_encode(&compressed)
}

fn changed_file(path: &str, data: &[u8]) -> Value {
    json!({
        "path": path,
        "sha256": coding::workspace::sha256_hex(data),
        "size": data.len(),
        "encoding": "gzip+base64",
        "data": gzip_base64(data)
    })
}

async fn open_workspace(client: &mut Harness, mock: &Mock, alias: &str, revision: i64) {
    mock.push("/api/workspaces", 201, meta(WS, None, revision));
    let opened = client
        .ok(
            "workspace_open",
            json!({"from": {"kind": "empty"}, "alias": alias}),
        )
        .await;
    assert_eq!(opened["id"], WS);
    assert_eq!(opened["revision"], json!(revision));
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.1 — protocol negotiation and capability advertisement
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mcpt_1_negotiation_advertises_tasks_only_when_enabled_and_declared() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-negotiation");

    // Flag on + client declares the extension + 2026-07-28: tasks extension advertised.
    {
        let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
        let init = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
        assert_eq!(init["result"]["protocolVersion"], TASK_PROTOCOL_VERSION);
        let capabilities = &init["result"]["capabilities"];
        assert_eq!(capabilities["tools"], json!({"listChanged": false}));
        let extensions = capabilities["extensions"].as_object().expect("extensions");
        assert_eq!(
            extensions
                .get(TASK_EXTENSION)
                .and_then(Value::as_object)
                .map(Map::len),
            Some(0)
        );
        assert_eq!(extensions.len(), 1);
    }

    // Flag off + client declares: capabilities byte-identical to today (no extensions key).
    {
        let mut client = Harness::spawn(&url, &journal, None);
        let init = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
        assert_eq!(init["result"]["protocolVersion"], TASK_PROTOCOL_VERSION);
        assert_eq!(
            init["result"]["capabilities"],
            json!({"resources": {"listChanged": false, "subscribe": false}, "tools": {"listChanged": false}})
        );
        assert_eq!(
            serde_json::to_string(&init["result"]["capabilities"]).expect("serialize"),
            r#"{"resources":{"listChanged":false,"subscribe":false},"tools":{"listChanged":false}}"#
        );
        assert!(init["result"]["capabilities"].get("extensions").is_none());
    }

    // Flag on + client does not declare the extension: still byte-identical to today.
    {
        let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
        let init = initialize(&mut client, TASK_PROTOCOL_VERSION, false).await;
        assert_eq!(init["result"]["protocolVersion"], TASK_PROTOCOL_VERSION);
        assert_eq!(
            init["result"]["capabilities"],
            json!({"resources": {"listChanged": false, "subscribe": false}, "tools": {"listChanged": false}})
        );
        assert!(init["result"]["capabilities"].get("extensions").is_none());
    }

    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_1_older_protocol_has_no_task_capability() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-older");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let init = initialize(&mut client, "2025-06-18", true).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        init["result"]["capabilities"],
        json!({"resources": {"listChanged": false, "subscribe": false}, "tools": {"listChanged": false}})
    );
    assert!(init["result"]["capabilities"].get("extensions").is_none());

    // The session is not task-capable even though the client declared the extension.
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_missing_capability(&get);
    let cancel = client
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_missing_capability(&cancel);

    // A tool call with a task parameter stays synchronous.
    let submitted = job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q}));
    mock.push("/api/jobs", 202, submitted.clone());
    let result = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            Some(json!({})),
        )
        .await;
    assert_eq!(result, expected_tool_ok(&submitted));
    assert!(result.get("resultType").is_none());
    assert!(result.get("taskId").is_none());
    assert!(mock.requests("/api/jobs/status").is_empty());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    let _ = std::fs::remove_file(&journal);
}

// A client that proposes a revision the server serves is answered with that same revision —
// including a legacy-era one added after the tasks extension landed.
#[tokio::test]
async fn mcpt_1_legacy_revision_is_echoed_back() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-legacy-echo");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let init = initialize(&mut client, "2025-11-25", true).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    // Flag on and the extension declared, but a legacy revision never advertises tasks.
    assert!(init["result"]["capabilities"].get("extensions").is_none());
    let _ = std::fs::remove_file(&journal);
}

// The fallback: a revision the server does not serve is a legacy peer, so it is answered with the
// highest legacy-era revision — never with the modern one, which makes such a client reject the
// handshake. The session it negotiates stays outside the tasks extension.
#[tokio::test]
async fn mcpt_1_unrecognised_version_negotiates_a_legacy_revision() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-unknown-version");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let init = initialize(&mut client, "1999-01-01", true).await;
    let answered = init["result"]["protocolVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("protocolVersion missing: {init}"));
    assert_eq!(answered, "2025-11-25");
    assert_ne!(answered, TASK_PROTOCOL_VERSION);
    assert!(answered < TASK_PROTOCOL_VERSION, "{answered}");
    assert!(init["result"]["capabilities"].get("extensions").is_none());

    // The negotiated session is not task-capable even though the client declared the extension.
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_missing_capability(&get);
    let _ = std::fs::remove_file(&journal);
}

// No `protocolVersion` at all is the same legacy peer: it must not be answered with the modern
// revision either.
#[tokio::test]
async fn mcpt_1_missing_version_negotiates_a_legacy_revision() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-missing-version");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let init = client
        .request(
            "initialize",
            json!({
                "capabilities": {"extensions": {TASK_EXTENSION: {}}},
                "clientInfo": {"name": "test", "version": "1"}
            }),
        )
        .await;
    client.notify("notifications/initialized", json!({})).await;
    let answered = init["result"]["protocolVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("protocolVersion missing: {init}"));
    assert_eq!(answered, "2025-11-25");
    assert_ne!(answered, TASK_PROTOCOL_VERSION);
    assert!(answered < TASK_PROTOCOL_VERSION, "{answered}");
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: three flag/negotiation gates in one matrix.
async fn mcpt_1_task_rpc_error_gates() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-gates");

    // Flag off: every task RPC is -32601 with the method name and no data.
    {
        let mut client = Harness::spawn(&url, &journal, None);
        let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
        for method in [
            "tasks/get",
            "tasks/cancel",
            "tasks/list",
            "tasks/result",
            "tasks/update",
        ] {
            let response = client.request(method, json!({"taskId": JOB_SUBMIT})).await;
            assert_method_not_found(&response, method);
        }
    }

    // Flag on, client did not negotiate the extension: -32021 with requiredCapabilities.
    {
        let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
        let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, false).await;
        for method in ["tasks/get", "tasks/cancel"] {
            let response = client.request(method, json!({"taskId": JOB_SUBMIT})).await;
            assert_missing_capability(&response);
        }
        let list = client.request("tasks/list", json!({})).await;
        assert_method_not_found(&list, "tasks/list");
    }

    // Tasks on + negotiated session: method-not-found for unimplemented task RPCs, and
    // task-not-found for missing/non-UUID/unknown ids (never touching HTTP without a record).
    {
        let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
        let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
        for method in ["tasks/list", "tasks/result", "tasks/update"] {
            let response = client.request(method, json!({})).await;
            assert_method_not_found(&response, method);
        }
        for params in [
            json!({}),
            json!({"taskId": "not-a-uuid"}),
            json!({"taskId": JOB_ABSENT}),
        ] {
            let response = client.request("tasks/get", params).await;
            assert_task_not_found(&response);
        }
        for params in [
            json!({}),
            json!({"taskId": "not-a-uuid"}),
            json!({"taskId": JOB_ABSENT}),
        ] {
            let response = client.request("tasks/cancel", params).await;
            assert_task_not_found(&response);
        }
        assert!(
            mock.requests("/api/jobs/status").is_empty(),
            "absent journal records must never hit HTTP"
        );
        assert!(mock.requests("/api/jobs/cancel").is_empty());
    }

    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.1b — server/discover (issue #185)
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mcpt_1_server_discover_returns_result() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-discover");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let response = client.request("server/discover", json!({})).await;
    let result = response
        .get("result")
        .unwrap_or_else(|| panic!("expected result: {response}"));
    let versions = result["supportedVersions"]
        .as_array()
        .unwrap_or_else(|| panic!("supportedVersions missing: {response}"));
    assert!(versions.contains(&json!("2026-07-28")));
    assert!(versions.contains(&json!("2024-11-05")));
    assert!(result["capabilities"]["tools"].is_object());
    assert!(result["capabilities"]["resources"].is_object());
    assert!(
        result["capabilities"]["extensions"]
            .get("io.modelcontextprotocol/tasks")
            .is_some()
    );
    let server_info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(server_info["name"], json!("coding-mcp"));
    assert!(server_info["version"].is_string());
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_1_server_discover_unsupported_version() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt1-discover-bad");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let response = client
        .request(
            "server/discover",
            json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "1999-01-01"}}),
        )
        .await;
    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("expected error: {response}"));
    assert_eq!(error["code"], -32_022, "{response}");
    assert_eq!(
        error["message"], "Unsupported protocol version",
        "{response}"
    );
    assert_eq!(error["data"]["requested"], json!("1999-01-01"));
    let supported = error["data"]["supported"]
        .as_array()
        .unwrap_or_else(|| panic!("data.supported missing: {response}"));
    assert!(supported.contains(&json!("2026-07-28")));
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.2 — job-backed tools return task handles; tool list classification
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mcpt_2_tools_list_marks_only_the_sixteen_task_augmentable_tools() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt2-list");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    let listed = client.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let augmentable: BTreeSet<&str> = [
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
    .collect();
    let mut marked = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        if augmentable.contains(name) {
            assert_eq!(
                tool["execution"],
                json!({"taskSupport": "optional"}),
                "{name}"
            );
            marked.insert(name);
        } else {
            assert!(
                tool.get("execution").is_none(),
                "{name} must not advertise taskSupport: {tool}"
            );
        }
    }
    assert_eq!(marked.len(), 16);
    assert_eq!(marked, augmentable);
    // 50 hand-written helper tools plus one generated `coding_action_<id>` tool per action
    // catalog entry (241 at the time of writing); none of the generated tools is task-augmentable.
    assert_eq!(
        tools.len(),
        52 + coding::action_catalog::catalog().actions.len()
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_2_job_submit_returns_task_handle_without_status_poll() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt2-submit");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );

    let result = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_task_handle(&result, JOB_SUBMIT, 604_800_000, Q, Q);

    let requests = mock.all_requests();
    let paths: Vec<&str> = requests
        .iter()
        .map(|request| request.path.as_str())
        .collect();
    assert_eq!(paths, vec!["/api/jobs"]);
    assert_eq!(requests[0].body["kind"], "command");
    assert!(
        requests[0].body["idempotency_key"]
            .as_str()
            .is_some_and(|key| !key.is_empty()),
        "submit must carry the deterministic idempotency key"
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_2_run_check_task_after_exactly_one_status_poll() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt2-run");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "check",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );

    let result = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}}),
            None,
        )
        .await;
    assert_task_handle(&result, JOB_GATE, 604_800_000, Q, S);

    let paths: Vec<String> = mock
        .all_requests()
        .into_iter()
        .map(|request| request.path)
        .collect();
    assert_eq!(
        paths,
        vec!["/api/jobs".to_owned(), "/api/jobs/status".to_owned()]
    );
    assert_eq!(mock.requests("/api/jobs").len(), 1);
    assert_eq!(mock.requests("/api/jobs/status").len(), 1);
    assert_eq!(mock.requests("/api/jobs")[0].body["kind"], "check");
    assert_eq!(
        mock.requests("/api/jobs/status")[0].body,
        json!({"id": JOB_GATE})
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_2_task_ttl_is_clamped() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt2-ttl");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    for job_id in [JOB_SUBMIT, JOB_GATE, JOB_REPO] {
        mock.push(
            "/api/jobs",
            202,
            job_at(job_id, "command", "queued", json!({"queued_at": Q})),
        );
    }
    let args = json!({"kind": "command", "input": {"command": {"argv": ["true"]}}});

    let low = client
        .call_task("job_submit", args.clone(), Some(json!({"ttl": 1})))
        .await;
    assert_task_handle(&low, JOB_SUBMIT, 60_000, Q, Q);
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let view = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(view["result"]["ttlMs"], json!(60_000), "{view}");

    let high = client
        .call_task(
            "job_submit",
            args.clone(),
            Some(json!({"ttl": 999_999_999_999_999_u64})),
        )
        .await;
    assert_task_handle(&high, JOB_GATE, 31_536_000_000, Q, Q);

    let middle = client
        .call_task("job_submit", args, Some(json!({"ttl": 120_000})))
        .await;
    assert_task_handle(&middle, JOB_REPO, 120_000, Q, Q);
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.3 — sync path is unchanged
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mcpt_3_sync_result_byte_identical_when_tasks_off() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt3-off");
    let mut client = Harness::spawn(&url, &journal, None);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    let submitted = job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q}));
    mock.push("/api/jobs", 202, submitted.clone());

    let result = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            Some(json!({})),
        )
        .await;
    assert_eq!(result, expected_tool_ok(&submitted));
    assert!(result.get("resultType").is_none());
    assert!(result.get("taskId").is_none());
    assert!(mock.requests("/api/jobs/status").is_empty());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_3_sync_when_client_did_not_declare_extension() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt3-undeclared");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, false).await;
    let submitted = job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q}));
    mock.push("/api/jobs", 202, submitted.clone());

    let result = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(result, expected_tool_ok(&submitted));
    assert!(result.get("resultType").is_none());
    assert!(result.get("taskId").is_none());
    assert!(mock.requests("/api/jobs/status").is_empty());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_3_task_mode_validates_wait_seconds_like_sync() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt3-wait-seconds");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    open_workspace(&mut client, &mock, "w", 1).await;

    for (tool, args) in [
        (
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}, "wait_seconds": "soon"}),
        ),
        (
            "deliver",
            json!({
                "workspace": "w",
                "repo": "acme/app",
                "title": "Fix",
                "wait_seconds": "soon"
            }),
        ),
        (
            "create_repo",
            json!({"repo": "acme/new", "wait_seconds": -1}),
        ),
        (
            "job_apply_files",
            json!({"job": JOB_SUBMIT, "wait_seconds": "soon"}),
        ),
    ] {
        let result = client.call_task(tool, args, None).await;
        assert_eq!(result["isError"], json!(true), "{tool}: {result}");
        assert!(result.get("taskId").is_none(), "{tool}: {result}");
        assert!(result.get("resultType").is_none(), "{tool}: {result}");
        let error = &result["structuredContent"]["error"];
        assert_eq!(error["class"], "invalid_argument", "{tool}: {result}");
        assert_eq!(
            error["message"], "wait_seconds must be a non-negative integer",
            "{tool}: {result}"
        );
    }
    assert!(
        mock.requests("/api/jobs").is_empty(),
        "malformed wait_seconds must fail before submitting"
    );
    assert!(mock.requests("/api/jobs/status").is_empty());

    // A valid wait_seconds still submits and returns a task handle.
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "check",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}, "wait_seconds": 5}),
            None,
        )
        .await;
    assert_eq!(created["resultType"], "task", "{created}");
    assert_eq!(created["taskId"], JOB_SUBMIT);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_3_non_augmentable_tool_stays_sync_with_tasks_negotiated() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt3-sync");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    let succeeded = job_at(
        JOB_SUBMIT,
        "check",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    mock.push("/api/jobs/status", 200, succeeded.clone());

    let result = client
        .call_task("job_status", json!({"job": JOB_SUBMIT}), Some(json!({})))
        .await;
    assert_eq!(result, expected_tool_ok(&succeeded));
    assert!(result.get("resultType").is_none());
    assert!(result.get("taskId").is_none());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: succeeded and failed terminal-first-check journeys.
async fn mcpt_3_terminal_job_at_first_status_check_returns_sync_result() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt3-terminal");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    // Succeeded at the first status check -> ordinary CallToolResult.
    let mut succeeded = job_at(
        JOB_SUBMIT,
        "check",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    succeeded["result"] = json!({"status": "succeeded", "checks": []});
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push("/api/jobs/status", 200, succeeded.clone());
    let result = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}}),
            None,
        )
        .await;
    assert_eq!(result, expected_tool_ok(&succeeded));
    assert!(result.get("resultType").is_none());
    assert!(result.get("taskId").is_none());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    assert_eq!(mock.requests("/api/jobs/status").len(), 1);

    // Failed at the first status check -> ordinary failed CallToolResult.
    let mut failed = job_at(
        JOB_GATE,
        "check",
        "failed",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    failed["error"] = json!({"code": "tests_failed", "message": "one test failed"});
    failed["result"] = json!({"status": "failed", "checks": [{"name": "test", "status": "failed"}], "error": null});
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push("/api/jobs/status", 200, failed.clone());
    let error_result = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-2"}}),
            None,
        )
        .await;
    let expected_error = json!({
        "class": "code_failed",
        "message": "one test failed",
        "retryable": false,
        "details": {"job": failed}
    });
    assert_eq!(error_result, expected_tool_error(&expected_error));
    assert!(error_result.get("resultType").is_none());
    assert!(error_result.get("taskId").is_none());
    assert_eq!(journal_task_lines(&journal), Vec::<Value>::new());
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.4 — tasks/get projects job state and reconstructs the sync result
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: failed, unsupported and timed_out job_submit verdicts.
async fn mcpt_4_tasks_get_job_submit_failed_unsupported_timed_out_are_tool_errors() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-submit-verdicts");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    // failed with failing checks -> completed with isError true and class code_failed
    let mut failed = job_at(
        JOB_SUBMIT,
        "command",
        "failed",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    failed["error"] = json!({"code": "tests_failed", "message": "one test failed"});
    failed["result"] = json!({"status": "failed", "checks": [{"name": "test", "status": "failed"}], "error": null});
    mock.push("/api/jobs/status", 200, failed.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed", "{get}");
    let expected_error = json!({
        "class": "code_failed",
        "message": "one test failed",
        "retryable": false,
        "details": {"job": failed}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));
    assert_eq!(result["result"]["isError"], json!(true));

    // unsupported -> completed with isError true and class unsupported
    let mut unsupported = job_at(
        JOB_SUBMIT,
        "command",
        "unsupported",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    unsupported["error"] = json!({"code": "unsupported_job_kind", "message": "kind not supported"});
    mock.push("/api/jobs/status", 200, unsupported.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed", "{get}");
    let expected_error = json!({
        "class": "unsupported",
        "message": "kind not supported",
        "retryable": false,
        "details": {"job": unsupported}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));
    assert_eq!(result["result"]["isError"], json!(true));

    // timed_out -> completed with isError true and class infra_transient (retryable)
    let mut timed_out = job_at(
        JOB_SUBMIT,
        "command",
        "timed_out",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    timed_out["error"] = json!({"code": "timeout", "message": "job timed out"});
    mock.push("/api/jobs/status", 200, timed_out.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed", "{get}");
    let expected_error = json!({
        "class": "infra_transient",
        "message": "job timed out",
        "retryable": true,
        "details": {"job": timed_out}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));
    assert_eq!(result["result"]["isError"], json!(true));
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: queued/running/succeeded projections of one task.
async fn mcpt_4_tasks_get_maps_status_timestamps_and_job_submit_result() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-status");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_task_handle(&created, JOB_SUBMIT, 604_800_000, Q, Q);

    // queued -> working, no result
    mock.push(
        "/api/jobs/status",
        200,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let queued = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &queued["result"];
    assert_eq!(result["resultType"], "complete", "{queued}");
    assert_eq!(result["taskId"], JOB_SUBMIT);
    assert_eq!(result["status"], "working");
    assert_eq!(result["createdAt"], Q);
    assert_eq!(result["lastUpdatedAt"], Q);
    assert_eq!(result["ttlMs"], json!(604_800_000));
    assert_eq!(result["pollIntervalMs"], json!(10));
    assert!(result.get("result").is_none());
    assert!(result.get("statusMessage").is_none());
    assert!(result.get("task").is_none());

    // running -> working, lastUpdatedAt is the max timing (started_at)
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let running = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &running["result"];
    assert_eq!(result["status"], "working");
    assert_eq!(result["createdAt"], Q);
    assert_eq!(result["lastUpdatedAt"], S);
    assert!(result.get("result").is_none());

    // succeeded -> completed, result equals the sync CallToolResult shape
    let mut succeeded = job_at(
        JOB_SUBMIT,
        "command",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    succeeded["result"] = json!({"status": "succeeded", "checks": []});
    mock.push("/api/jobs/status", 200, succeeded.clone());
    let completed = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &completed["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["status"], "completed");
    assert_eq!(result["createdAt"], Q);
    assert_eq!(result["lastUpdatedAt"], F);
    assert_eq!(result["ttlMs"], json!(604_800_000));
    assert!(result.get("statusMessage").is_none());
    assert_eq!(result["result"], expected_tool_ok(&succeeded));
    assert_eq!(result["result"]["isError"], json!(false));
    assert_eq!(result["result"]["structuredContent"], succeeded);
    assert_eq!(mock.requests("/api/jobs/status").len(), 3);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: every terminal verdict and the cancel projection.
async fn mcpt_4_tasks_get_failed_unsupported_timed_out_and_cancelled() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-verdicts");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "check",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}}),
            None,
        )
        .await;
    assert_eq!(created["resultType"], "task");

    // failed -> completed with isError true and the sync error class/details
    let mut failed = job_at(
        JOB_SUBMIT,
        "check",
        "failed",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    failed["error"] = json!({"code": "tests_failed", "message": "one test failed"});
    failed["result"] = json!({"status": "failed", "checks": [{"name": "test", "status": "failed"}], "error": null});
    mock.push("/api/jobs/status", 200, failed.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed", "{get}");
    assert_eq!(result["lastUpdatedAt"], F);
    assert_eq!(result["statusMessage"], "one test failed");
    let expected_error = json!({
        "class": "code_failed",
        "message": "one test failed",
        "retryable": false,
        "details": {"job": failed}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));
    assert_eq!(result["result"]["isError"], json!(true));

    // unsupported -> completed with isError true, class unsupported
    let mut unsupported = job_at(
        JOB_SUBMIT,
        "check",
        "unsupported",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    unsupported["error"] = json!({"code": "unsupported_job_kind", "message": "kind not supported"});
    mock.push("/api/jobs/status", 200, unsupported.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed");
    assert_eq!(result["statusMessage"], "kind not supported");
    let expected_error = json!({
        "class": "unsupported",
        "message": "kind not supported",
        "retryable": false,
        "details": {"job": unsupported}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));

    // timed_out -> completed with isError true, class infra_transient retryable
    let mut timed_out = job_at(
        JOB_SUBMIT,
        "check",
        "timed_out",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    timed_out["error"] = json!({"code": "timeout", "message": "job timed out"});
    mock.push("/api/jobs/status", 200, timed_out.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed");
    assert_eq!(result["statusMessage"], "job timed out");
    let expected_error = json!({
        "class": "infra_transient",
        "message": "job timed out",
        "retryable": true,
        "details": {"job": timed_out}
    });
    assert_eq!(result["result"], expected_tool_error(&expected_error));

    // cancelled -> cancelled with no result
    let cancelled = job_at(
        JOB_SUBMIT,
        "check",
        "cancelled",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    mock.push("/api/jobs/status", 200, cancelled);
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["status"], "cancelled");
    assert_eq!(result["lastUpdatedAt"], F);
    assert!(result.get("result").is_none());
    assert!(result.get("statusMessage").is_none());

    // running with cancel_requested -> working + "cancel requested"
    let mut cancelling = job_at(
        JOB_SUBMIT,
        "check",
        "running",
        json!({"queued_at": Q, "started_at": S}),
    );
    cancelling["cancel_requested"] = json!(true);
    mock.push("/api/jobs/status", 200, cancelling);
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "working");
    assert_eq!(result["statusMessage"], "cancel requested");
    assert_eq!(result["lastUpdatedAt"], S);
    assert!(result.get("result").is_none());
    let _ = std::fs::remove_file(&journal);
}

/// CC-CIWAIT-TIMEDOUT-03: a task-augmented `ci_wait` job that ended in its normal `timed_out`
/// state is a completed task whose result is a successful tool result, not an error; the
/// `fail_job` infra timeout of the same kind stays a tool error.
#[tokio::test]
async fn mcpt_4_tasks_get_ci_wait_timed_out_is_a_successful_result() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-ciwait-timeout");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "ci_wait", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "ci_wait", "input": {"ci_wait": {"repo": "acme/app", "pr": 7}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    let mut pending = job_at(
        JOB_SUBMIT,
        "ci_wait",
        "timed_out",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    pending["result"] = json!({
        "status": "timeout",
        "state": "timed_out",
        "terminal": false,
        "timed_out": true,
        "summary": "ci_wait: timed out after 900s for acme/app#7; CI was still pending or missing checks"
    });
    mock.push("/api/jobs/status", 200, pending.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "completed", "{get}");
    assert_eq!(get["result"]["result"], expected_tool_ok(&pending));
    assert_eq!(get["result"]["result"]["isError"], json!(false));

    let mut infra = job_at(
        JOB_SUBMIT,
        "ci_wait",
        "timed_out",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    infra["error"] = json!({"code": "timeout", "message": "job timed out"});
    mock.push("/api/jobs/status", 200, infra.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "completed", "{get}");
    let expected_error = json!({
        "class": "infra_transient",
        "message": "job timed out",
        "retryable": true,
        "details": {"job": infra}
    });
    assert_eq!(
        get["result"]["result"],
        expected_tool_error(&expected_error)
    );
    assert_eq!(get["result"]["result"]["isError"], json!(true));
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: three tool families in one completed-task journey.
async fn mcpt_4_tasks_get_reconstructs_results_per_tool_family() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-families");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    // run_check completed
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "check",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "run_check",
            json!({"source": {"kind": "upload", "id": "src-1"}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);
    let mut succeeded = job_at(
        JOB_SUBMIT,
        "check",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    succeeded["result"] =
        json!({"status": "succeeded", "checks": [{"name": "check", "status": "passed"}]});
    mock.push("/api/jobs/status", 200, succeeded.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "completed");
    assert_eq!(get["result"]["result"], expected_tool_ok(&succeeded));

    // deliver completed
    open_workspace(&mut client, &mock, "w", 2).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "github_op", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "github_op",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "deliver",
            json!({"workspace": "w", "repo": "acme/app", "title": "Fix"}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_GATE);
    let mut delivered = job_at(
        JOB_GATE,
        "github_op",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    delivered["result"] = json!({"status": "succeeded", "checks": [], "pr": {"number": 7}});
    mock.push("/api/jobs/status", 200, delivered.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_GATE}))
        .await;
    assert_eq!(get["result"]["status"], "completed");
    assert_eq!(get["result"]["result"], expected_tool_ok(&delivered));

    // create_repo completed
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_REPO, "repo_create", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_REPO,
            "repo_create",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "create_repo",
            json!({"repo": "acme/new", "private": true}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_REPO);
    let mut repo_created = job_at(
        JOB_REPO,
        "repo_create",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    repo_created["result"] =
        json!({"status": "succeeded", "checks": [], "repo": {"full_name": "acme/new"}});
    mock.push("/api/jobs/status", 200, repo_created.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_REPO}))
        .await;
    assert_eq!(get["result"]["status"], "completed");
    assert_eq!(get["result"]["result"], expected_tool_ok(&repo_created));
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: replay from snapshot plus stale snapshot error.
async fn mcpt_4_job_apply_files_task_replays_recorded_snapshot_only() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-apply");
    let files = json!([changed_file("Cargo.toml", b"toml = true\n")]);

    // Submit the job with tasks off so the journal has a job snapshot but no task record yet.
    let mut sync_client = Harness::spawn(&url, &journal, None);
    open_workspace(&mut sync_client, &mock, "w", 5).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "format", "queued", json!({"queued_at": Q})),
    );
    let submitted = sync_client
        .ok(
            "job_submit",
            json!({"kind": "format", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    assert_eq!(submitted["id"], JOB_SUBMIT);

    // Tasks-on adapter records the job_apply_files task with a snapshot of revision 5.
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task("job_apply_files", json!({"job": JOB_SUBMIT}), None)
        .await;
    assert_eq!(created["resultType"], "task");
    assert_eq!(created["taskId"], JOB_SUBMIT);

    // Advance the journal revision after the snapshot: replay must still use revision 5.
    mock.push("/api/workspaces/status", 200, meta(WS, None, 6));
    let used = client.ok("workspace_use", json!({"workspace": "w"})).await;
    assert_eq!(used["revision"], json!(6));

    let mut done = job_at(
        JOB_SUBMIT,
        "format",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({
        "status": "succeeded",
        "checks": [],
        "files": files.clone(),
        "workspaces": [{"id": WS, "revision": 5}]
    });
    mock.push("/api/jobs/status", 200, done);
    let applied = json!({"id": WS, "revision": 6, "results": []});
    mock.push("/api/workspaces/apply", 200, applied.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "completed", "{get}");
    assert_eq!(get["result"]["result"], expected_tool_ok(&applied));
    let apply_calls = mock.requests("/api/workspaces/apply");
    assert_eq!(apply_calls.len(), 1);
    let replay = &apply_calls[0];
    assert_eq!(replay.body["id"], WS);
    assert_eq!(replay.body["expected_revision"], json!(5));
    assert_eq!(replay.body["ops"][0]["path"], "Cargo.toml");
    assert!(replay.headers.contains_key("idempotency-key"));

    // A stale snapshot (expected_revision recorded at task creation) keeps the same error.
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "format", "queued", json!({"queued_at": Q})),
    );
    let submitted = sync_client
        .ok(
            "job_submit",
            json!({"kind": "format", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    assert_eq!(submitted["id"], JOB_GATE);
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "job_apply_files",
            json!({"job": JOB_GATE, "expected_revision": 99}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_GATE);
    let mut stale_job = job_at(
        JOB_GATE,
        "format",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    stale_job["result"] = json!({
        "status": "succeeded",
        "checks": [],
        "files": files,
        "workspaces": [{"id": WS, "revision": 6}]
    });
    mock.push("/api/jobs/status", 200, stale_job);
    let get = client
        .request("tasks/get", json!({"taskId": JOB_GATE}))
        .await;
    let result = &get["result"];
    assert_eq!(result["status"], "completed");
    assert_eq!(result["result"]["isError"], json!(true));
    let error = &result["result"]["structuredContent"]["error"];
    assert_eq!(error["class"], "stale_snapshot");
    assert_eq!(error["retryable"], json!(false));
    assert_eq!(
        error["message"],
        "expected_revision 99 differs from the recorded revision 6"
    );
    assert_eq!(
        mock.requests("/api/workspaces/apply").len(),
        1,
        "a stale snapshot must not reach the apply route"
    );
    drop(sync_client);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: task creation, terminal apply and journal assertions.
async fn mcpt_4_job_apply_files_does_not_reuse_another_tools_task_record() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-apply-foreign-record");
    let files = json!([changed_file("Cargo.toml", b"toml = true\n")]);
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    open_workspace(&mut client, &mock, "w", 5).await;

    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "format", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "run_format",
            json!({"source": {"kind": "workspace", "id": "w"}}),
            None,
        )
        .await;
    assert_eq!(created["resultType"], "task", "{created}");
    assert_eq!(created["taskId"], JOB_SUBMIT);
    let task_lines = journal_task_lines(&journal);
    assert_eq!(task_lines.len(), 1);
    assert_eq!(task_lines[0]["tool"], "run_format");

    let mut done = job_at(
        JOB_SUBMIT,
        "format",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({
        "status": "succeeded",
        "checks": [],
        "files": files,
        "workspaces": [{"id": WS, "revision": 5}]
    });
    let applied = json!({"id": WS, "revision": 6, "results": []});
    mock.push("/api/jobs/status", 200, done);
    mock.push("/api/workspaces/apply", 200, applied.clone());

    let result = client
        .call_task("job_apply_files", json!({"job": JOB_SUBMIT}), None)
        .await;
    assert_eq!(result, expected_tool_ok(&applied), "{result}");
    assert!(result.get("taskId").is_none(), "{result}");
    assert!(result.get("resultType").is_none(), "{result}");

    let apply_calls = mock.requests("/api/workspaces/apply");
    assert_eq!(apply_calls.len(), 1);
    assert_eq!(apply_calls[0].body["id"], WS);
    assert_eq!(apply_calls[0].body["expected_revision"], json!(5));
    assert_eq!(apply_calls[0].body["ops"][0]["path"], "Cargo.toml");
    let task_lines = journal_task_lines(&journal);
    assert_eq!(
        task_lines.len(),
        1,
        "job_apply_files must not write a second task record: {task_lines:?}"
    );
    assert_eq!(task_lines[0]["tool"], "run_format");
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_4_job_apply_files_with_another_tools_record_non_terminal_follows_sync_flow() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-apply-foreign-running");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    open_workspace(&mut client, &mock, "w", 5).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "format", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task(
            "run_format",
            json!({"source": {"kind": "workspace", "id": "w"}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    let running = job_at(
        JOB_SUBMIT,
        "format",
        "running",
        json!({"queued_at": Q, "started_at": S}),
    );
    mock.push("/api/jobs/status", 200, running.clone());
    mock.push("/api/jobs/status", 200, running);
    let result = client
        .call_task("job_apply_files", json!({"job": JOB_SUBMIT}), None)
        .await;
    assert_eq!(result["isError"], json!(true), "{result}");
    assert!(result.get("taskId").is_none(), "{result}");
    assert!(result.get("resultType").is_none(), "{result}");
    let error = &result["structuredContent"]["error"];
    assert_eq!(error["class"], "infra_transient", "{result}");
    assert_eq!(error["retryable"], json!(true), "{result}");
    assert_eq!(
        error["message"],
        format!("job {JOB_SUBMIT} is still not terminal; call job_wait first"),
        "{result}"
    );
    assert!(mock.requests("/api/workspaces/apply").is_empty());
    let task_lines = journal_task_lines(&journal);
    assert_eq!(
        task_lines.len(),
        1,
        "job_apply_files must not write a second task record: {task_lines:?}"
    );
    assert_eq!(task_lines[0]["tool"], "run_format");
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_4_tasks_get_unknown_and_service_404_are_task_not_found() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt4-unknown");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    // Unknown UUID with no journal record never hits the service.
    let unknown = client
        .request("tasks/get", json!({"taskId": JOB_ABSENT}))
        .await;
    assert_task_not_found(&unknown);
    assert!(mock.requests("/api/jobs/status").is_empty());

    // Missing and non-UUID ids are the same task-not-found.
    for params in [
        json!({}),
        json!({"taskId": "not-a-uuid"}),
        json!({"taskId": 123}),
    ] {
        let response = client.request("tasks/get", params).await;
        assert_task_not_found(&response);
    }

    // Record present but the service answers 404.
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);
    let (status, body) = error_reply(404, "job_not_found");
    mock.push("/api/jobs/status", status, body);
    let missing = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&missing);
    assert_eq!(mock.requests("/api/jobs/status").len(), 1);
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.5 — tasks/cancel is cooperative and idempotent
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: cancel, convergence, repeat and terminal-ack journey.
async fn mcpt_5_tasks_cancel_is_cooperative_and_idempotent() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt5-cancel");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    // Cancel requests a cooperative job cancel and acknowledges immediately.
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let mut requested = job_at(
        JOB_SUBMIT,
        "command",
        "running",
        json!({"queued_at": Q, "started_at": S}),
    );
    requested["cancel_requested"] = json!(true);
    mock.push("/api/jobs/cancel", 200, requested);
    let cancelled = client
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(
        cancelled["result"],
        json!({"resultType": "complete"}),
        "{cancelled}"
    );
    assert_eq!(mock.requests("/api/jobs/cancel").len(), 1);
    assert_eq!(
        mock.requests("/api/jobs/cancel")[0].body,
        json!({"id": JOB_SUBMIT})
    );

    // The task stays working with "cancel requested" until the worker converges it.
    let mut cancelling = job_at(
        JOB_SUBMIT,
        "command",
        "running",
        json!({"queued_at": Q, "started_at": S}),
    );
    cancelling["cancel_requested"] = json!(true);
    mock.push("/api/jobs/status", 200, cancelling);
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "working");
    assert_eq!(get["result"]["statusMessage"], "cancel requested");
    assert!(get["result"].get("result").is_none());

    // Once the worker converges it -> cancelled with no result.
    let cancelled_job = job_at(
        JOB_SUBMIT,
        "command",
        "cancelled",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    mock.push("/api/jobs/status", 200, cancelled_job.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_eq!(get["result"]["status"], "cancelled");
    assert!(get["result"].get("result").is_none());

    // A repeat cancel and a cancel of a terminal task are idempotent acknowledgements.
    for _ in 0..2 {
        mock.push("/api/jobs/status", 200, cancelled_job.clone());
        mock.push("/api/jobs/cancel", 200, cancelled_job.clone());
        let ack = client
            .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
            .await;
        assert_eq!(ack["result"], json!({"resultType": "complete"}), "{ack}");
    }
    assert_eq!(mock.requests("/api/jobs/cancel").len(), 3);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_5_tasks_cancel_unknown_and_foreign_are_task_not_found() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt5-unknown");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    let unknown = client
        .request("tasks/cancel", json!({"taskId": JOB_ABSENT}))
        .await;
    assert_task_not_found(&unknown);
    assert!(mock.requests("/api/jobs/status").is_empty());
    assert!(mock.requests("/api/jobs/cancel").is_empty());

    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    // Record present, but the lookup status answers 404 (foreign/unknown job).
    let (status, body) = error_reply(404, "job_not_found");
    mock.push("/api/jobs/status", status, body);
    let foreign = client
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&foreign);
    assert!(mock.requests("/api/jobs/cancel").is_empty());

    // Lookup succeeds, but the cancel route answers 404.
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let (status, body) = error_reply(404, "job_not_found");
    mock.push("/api/jobs/cancel", status, body);
    let route_missing = client
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&route_missing);
    assert_eq!(mock.requests("/api/jobs/cancel").len(), 1);
    assert_eq!(
        mock.requests("/api/jobs/cancel")[0].body,
        json!({"id": JOB_SUBMIT})
    );
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.6 — concurrent requests are answered during an in-flight call
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one in-flight call with three concurrent requests.
async fn mcpt_6_concurrent_requests_answered_during_inflight_call() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt6-concurrent");
    let mut client = Harness::spawn_with_env(
        &url,
        &journal,
        None,
        None,
        &[("CODING_MCP_TASKS", "1"), ("CODING_MCP_POLL_MS", "100")],
    );
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q})),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);
    assert_eq!(created["pollIntervalMs"], json!(100));

    // Status stays running: job_wait blocks for its full wait_seconds (3 s).
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let mut cancelling = job_at(
        JOB_SUBMIT,
        "command",
        "running",
        json!({"queued_at": Q, "started_at": S}),
    );
    cancelling["cancel_requested"] = json!(true);
    mock.push("/api/jobs/cancel", 200, cancelling);

    let start = Instant::now();
    let long_id = client
        .send_request(
            "tools/call",
            json!({"name": "job_wait", "arguments": {"job": JOB_SUBMIT, "wait_seconds": 3}}),
        )
        .await;
    let ping_id = client.send_request("ping", json!({})).await;
    let get_id = client
        .send_request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    let cancel_id = client
        .send_request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;

    let ping = client.read_response(ping_id).await;
    assert_eq!(ping["id"], json!(ping_id));
    assert_eq!(ping["result"], json!({}), "{ping}");
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "ping waited for the in-flight job_wait: {:?}",
        start.elapsed()
    );

    let get = client.read_response(get_id).await;
    assert_eq!(get["id"], json!(get_id));
    let result = &get["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["taskId"], JOB_SUBMIT);
    assert_eq!(result["status"], "working");
    assert!(result.get("result").is_none());

    let cancel = client.read_response(cancel_id).await;
    assert_eq!(cancel["id"], json!(cancel_id));
    assert_eq!(cancel["result"], json!({"resultType": "complete"}));
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "concurrent responses waited for the in-flight job_wait: {:?}",
        start.elapsed()
    );

    let long = client.read_response(long_id).await;
    assert_eq!(long["id"], json!(long_id));
    assert_eq!(long["result"]["isError"], json!(false), "{long}");
    assert_eq!(long["result"]["structuredContent"]["id"], JOB_SUBMIT);
    assert_eq!(
        long["result"]["structuredContent"]["wait_timed_out"],
        json!(true)
    );
    assert!(
        start.elapsed() >= Duration::from_millis(1500),
        "job_wait returned before its wait elapsed: {:?}",
        start.elapsed()
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_6_notifications_cancelled_aborts_inflight_request_and_adapter_stays_alive() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt6-cancel-notification");
    let mut client = Harness::spawn_with_env(
        &url,
        &journal,
        None,
        None,
        &[("CODING_MCP_TASKS", "1"), ("CODING_MCP_POLL_MS", "100")],
    );
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "command",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let start = Instant::now();
    let long_id = client
        .send_request(
            "tools/call",
            json!({"name": "job_wait", "arguments": {"job": JOB_SUBMIT, "wait_seconds": 4}}),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    client
        .notify("notifications/cancelled", json!({"requestId": long_id}))
        .await;
    let ping_id = client.send_request("ping", json!({})).await;
    let ping = client.read_response(ping_id).await;
    assert_eq!(ping["id"], json!(ping_id));
    assert_eq!(ping["result"], json!({}), "{ping}");
    assert!(
        start.elapsed() < Duration::from_millis(2000),
        "adapter did not answer ping after cancelling the in-flight call: {:?}",
        start.elapsed()
    );

    // Polling for the aborted request stops while the adapter stays responsive.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let settled = mock.requests("/api/jobs/status").len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        mock.requests("/api/jobs/status").len(),
        settled,
        "aborted job_wait kept polling /api/jobs/status"
    );
    let next_ping = client.request("ping", json!({})).await;
    assert_eq!(next_ping["result"], json!({}), "{next_ping}");
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.7 — task TTL expiry and tenant-scoped journal records without secrets
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: journal record, secrets, then second-tenant lookup.
async fn mcpt_7_task_record_journal_is_tenant_scoped_and_has_no_secrets() {
    const TOKEN: &str = "TOKENSECRET-MCPT";
    const CONTENT: &str = "REPO-CONTENT-MARKER-MCPT";
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt7-journal");

    // Tasks-off harness opens/writes/submits so the journal has a job snapshot and content
    // history but no task record yet.
    let mut sync_client = Harness::spawn(&url, &journal, Some(TOKEN));
    open_workspace(&mut sync_client, &mock, "w", 5).await;
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 5, "results": []}),
    );
    sync_client
        .ok(
            "write",
            json!({"workspace": "w", "path": "a.txt", "text": CONTENT}),
        )
        .await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "format", "queued", json!({"queued_at": Q})),
    );
    let submitted = sync_client
        .ok(
            "job_submit",
            json!({"kind": "format", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    assert_eq!(submitted["id"], JOB_SUBMIT);
    drop(sync_client);

    let mut client = Harness::spawn_with_env(&url, &journal, Some(TOKEN), None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let created = client
        .call_task("job_apply_files", json!({"job": JOB_SUBMIT}), None)
        .await;
    assert_eq!(created["taskId"], JOB_SUBMIT);

    let text = journal_text(&journal);
    assert!(!text.contains(TOKEN), "journal stored the token");
    assert!(!text.contains(CONTENT), "journal stored repository content");
    let task_lines = journal_task_lines(&journal);
    assert_eq!(task_lines.len(), 1, "task records: {task_lines:?}");
    let line = &task_lines[0];
    assert_eq!(line["type"], "task");
    assert_eq!(line["task_id"], JOB_SUBMIT);
    assert_eq!(line["tenant"], "test-tenant");
    assert_eq!(line["tool"], "job_apply_files");
    assert_eq!(line["created_at"], Q);
    assert_eq!(line["ttl_ms"], json!(604_800_000));
    assert_eq!(line["snapshot"]["workspace_id"], WS);
    assert_eq!(line["snapshot"]["revision"], json!(5));

    // Another tenant sharing the journal path cannot see the task and never hits HTTP.
    let status_before = mock.requests("/api/jobs/status").len();
    let mut other = Harness::spawn_with_env(
        &url,
        &journal,
        Some(TOKEN),
        None,
        &[("CODING_MCP_TASKS", "1"), ("CODING_TENANT", "other-tenant")],
    );
    let _ = initialize(&mut other, TASK_PROTOCOL_VERSION, true).await;
    let foreign = other
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&foreign);
    let foreign_cancel = other
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&foreign_cancel);
    assert_eq!(mock.requests("/api/jobs/status").len(), status_before);
    assert_eq!(journal_task_lines(&journal).len(), 1);
    drop(other);
    drop(client);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: expiry, HTTP reachability and working task in one test.
async fn mcpt_7_task_ttl_expiry_and_working_never_expires() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt7-ttl");
    let mut client = Harness::spawn_with_env(
        &url,
        &journal,
        None,
        None,
        &[
            ("CODING_MCP_TASKS", "1"),
            ("CODING_MCP_TASK_TTL_MS", "60000"),
        ],
    );
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    // Terminal job finished years ago with a 60 s ttl -> expired for get and cancel.
    mock.push(
        "/api/jobs",
        202,
        job_at(
            JOB_SUBMIT,
            "command",
            "queued",
            json!({"queued_at": "2000-01-01T00:00:00Z"}),
        ),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_task_handle(
        &created,
        JOB_SUBMIT,
        60_000,
        "2000-01-01T00:00:00Z",
        "2000-01-01T00:00:00Z",
    );
    let expired = job_at(
        JOB_SUBMIT,
        "command",
        "succeeded",
        json!({
            "queued_at": "2000-01-01T00:00:00Z",
            "started_at": "2000-01-01T00:00:01Z",
            "finished_at": "2000-01-01T00:01:00Z"
        }),
    );
    mock.push("/api/jobs/status", 200, expired.clone());
    let get = client
        .request("tasks/get", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&get);
    mock.push("/api/jobs/status", 200, expired.clone());
    let cancel = client
        .request("tasks/cancel", json!({"taskId": JOB_SUBMIT}))
        .await;
    assert_task_not_found(&cancel);
    assert!(mock.requests("/api/jobs/cancel").is_empty());

    // The job itself stays reachable over HTTP.
    mock.push("/api/jobs/status", 200, expired.clone());
    let status = client.ok("job_status", json!({"job": JOB_SUBMIT})).await;
    assert_eq!(status, expired);

    // A working task never expires, even with old timings and a 60 s ttl.
    mock.push(
        "/api/jobs",
        202,
        job_at(
            JOB_GATE,
            "command",
            "queued",
            json!({"queued_at": "2000-01-01T00:00:00Z"}),
        ),
    );
    let created = client
        .call_task(
            "job_submit",
            json!({"kind": "command", "input": {"command": {"argv": ["true"]}}}),
            None,
        )
        .await;
    assert_eq!(created["taskId"], JOB_GATE);
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "command",
            "running",
            json!({
                "queued_at": "2000-01-01T00:00:00Z",
                "started_at": "2000-01-01T00:00:01Z"
            }),
        ),
    );
    let get = client
        .request("tasks/get", json!({"taskId": JOB_GATE}))
        .await;
    let result = &get["result"];
    assert_eq!(result["resultType"], "complete", "{get}");
    assert_eq!(result["status"], "working");
    assert_eq!(result["taskId"], JOB_GATE);
    assert_eq!(result["ttlMs"], json!(60_000));
    assert!(result.get("result").is_none());
    let _ = std::fs::remove_file(&journal);
}

// ─────────────────────────────────────────────────────────────────────────────
// MCPT.8 — idempotent retry returns the same task
// ─────────────────────────────────────────────────────────────────────────────

fn assert_repeated_task(result: &Value, task_id: &str) {
    assert_eq!(result["resultType"], "task", "{result}");
    assert_eq!(result["taskId"], task_id, "{result}");
    assert_eq!(result["status"], "working", "{result}");
    assert!(result.get("result").is_none(), "{result}");
    assert!(result.get("task").is_none(), "{result}");
}

#[tokio::test]
async fn mcpt_8_repeated_identical_task_call_returns_same_task_and_one_record() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt8-idempotent");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;

    let live = job_at(JOB_SUBMIT, "command", "queued", json!({"queued_at": Q}));
    let succeeded = job_at(
        JOB_SUBMIT,
        "command",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    mock.push("/api/jobs", 202, live);
    mock.push("/api/jobs", 202, succeeded);
    let args = json!({"kind": "command", "input": {"command": {"argv": ["true"]}}});

    let first = client.call_task("job_submit", args.clone(), None).await;
    let second = client.call_task("job_submit", args, None).await;
    assert_repeated_task(&first, JOB_SUBMIT);
    assert_repeated_task(&second, JOB_SUBMIT);

    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 2);
    let first_key = submits[0].body["idempotency_key"]
        .as_str()
        .expect("idempotency key");
    let second_key = submits[1].body["idempotency_key"]
        .as_str()
        .expect("idempotency key");
    assert_eq!(first_key, second_key);
    assert_ne!(first_key, "");

    let task_lines = journal_task_lines(&journal);
    assert_eq!(task_lines.len(), 1, "task records: {task_lines:?}");
    assert_eq!(task_lines[0]["task_id"], JOB_SUBMIT);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_8_idempotent_run_check_retry_returns_same_task() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt8-run");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "check", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "check",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let args = json!({"source": {"kind": "upload", "id": "src-1"}});
    let first = client.call_task("run_check", args.clone(), None).await;
    assert_repeated_task(&first, JOB_GATE);

    // The service idempotency returns the same job, now succeeded; the repeated task call must
    // still return the same CreateTaskResult, never the synchronous CallToolResult.
    let mut done = job_at(
        JOB_GATE,
        "check",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({"status": "succeeded", "checks": []});
    mock.push("/api/jobs", 202, done.clone());
    mock.push("/api/jobs/status", 200, done.clone());
    mock.push("/api/jobs/status", 200, done);
    let second = client.call_task("run_check", args, None).await;
    assert_repeated_task(&second, JOB_GATE);
    assert_eq!(journal_task_lines(&journal).len(), 1);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_8_idempotent_deliver_retry_returns_same_task() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt8-deliver");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    open_workspace(&mut client, &mock, "w", 2).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_GATE, "github_op", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_GATE,
            "github_op",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let args = json!({"workspace": "w", "repo": "acme/app", "title": "Fix"});
    let first = client.call_task("deliver", args.clone(), None).await;
    assert_repeated_task(&first, JOB_GATE);

    let mut done = job_at(
        JOB_GATE,
        "github_op",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({"status": "succeeded", "checks": []});
    mock.push("/api/jobs", 202, done.clone());
    mock.push("/api/jobs/status", 200, done.clone());
    mock.push("/api/jobs/status", 200, done);
    let second = client.call_task("deliver", args, None).await;
    assert_repeated_task(&second, JOB_GATE);
    assert_eq!(journal_task_lines(&journal).len(), 1);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_8_idempotent_create_repo_retry_returns_same_task() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt8-repo");
    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_REPO, "repo_create", "queued", json!({"queued_at": Q})),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_REPO,
            "repo_create",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let args = json!({"repo": "acme/new", "private": true});
    let first = client.call_task("create_repo", args.clone(), None).await;
    assert_repeated_task(&first, JOB_REPO);

    let mut done = job_at(
        JOB_REPO,
        "repo_create",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({"status": "succeeded", "checks": []});
    mock.push("/api/jobs", 202, done.clone());
    mock.push("/api/jobs/status", 200, done.clone());
    mock.push("/api/jobs/status", 200, done);
    let second = client.call_task("create_repo", args, None).await;
    assert_repeated_task(&second, JOB_REPO);
    assert_eq!(journal_task_lines(&journal).len(), 1);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn mcpt_8_idempotent_job_apply_files_retry_returns_same_task() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("mcpt8-apply");
    let mut sync_client = Harness::spawn(&url, &journal, None);
    open_workspace(&mut sync_client, &mock, "w", 5).await;
    mock.push(
        "/api/jobs",
        202,
        job_at(JOB_SUBMIT, "format", "queued", json!({"queued_at": Q})),
    );
    let submitted = sync_client
        .ok(
            "job_submit",
            json!({"kind": "format", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    assert_eq!(submitted["id"], JOB_SUBMIT);

    let mut client = Harness::spawn_with_env(&url, &journal, None, None, TASKS_ENV);
    let _ = initialize(&mut client, TASK_PROTOCOL_VERSION, true).await;
    mock.push(
        "/api/jobs/status",
        200,
        job_at(
            JOB_SUBMIT,
            "format",
            "running",
            json!({"queued_at": Q, "started_at": S}),
        ),
    );
    let args = json!({"job": JOB_SUBMIT});
    let first = client
        .call_task("job_apply_files", args.clone(), None)
        .await;
    assert_repeated_task(&first, JOB_SUBMIT);

    let mut done = job_at(
        JOB_SUBMIT,
        "format",
        "succeeded",
        json!({"queued_at": Q, "started_at": S, "finished_at": F}),
    );
    done["result"] = json!({
        "status": "succeeded",
        "checks": [],
        "files": [],
        "workspaces": [{"id": WS, "revision": 5}]
    });
    mock.push("/api/jobs/status", 200, done.clone());
    mock.push("/api/jobs/status", 200, done);
    let second = client.call_task("job_apply_files", args, None).await;
    assert_repeated_task(&second, JOB_SUBMIT);
    assert_eq!(journal_task_lines(&journal).len(), 1);
    drop(sync_client);
    let _ = std::fs::remove_file(&journal);
}
