//! JSON-RPC 2.0 / MCP protocol handling over stdio.
//!
//! Only `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call` and
//! `notifications/cancelled` are handled. Every response is one JSON line on stdout; logs (if
//! any) go to stderr.

use std::io;
use std::process::ExitCode;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::error::{AdapterError, ErrorClass};
use super::tools::{self, Context};

const PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";

struct Server {
    ctx: Context,
}

impl Server {
    fn new() -> Result<Self, AdapterError> {
        Ok(Self {
            ctx: Context::new()?,
        })
    }

    async fn handle_line(&self, line: &str) -> Option<Value> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(_) => {
                return Some(rpc_error(
                    &Value::Null,
                    -32_700,
                    "parse error",
                    ErrorClass::InvalidArgument,
                ));
            }
        };
        if parsed.is_array() {
            return Some(rpc_error(
                &Value::Null,
                -32_600,
                "batch requests are not supported",
                ErrorClass::InvalidArgument,
            ));
        }
        let Some(object) = parsed.as_object() else {
            return Some(rpc_error(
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
            if is_notification {
                return None;
            }
            return Some(rpc_error(
                &id_for_error,
                -32_600,
                "missing method",
                ErrorClass::InvalidArgument,
            ));
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            if is_notification {
                return None;
            }
            return Some(rpc_error(
                &id_for_error,
                -32_600,
                "jsonrpc must be 2.0",
                ErrorClass::InvalidArgument,
            ));
        }
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => {
                let id = id?;
                Some(rpc_result(&id, &initialize_result(&params)))
            }
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => {
                let id = id?;
                Some(rpc_result(&id, &json!({})))
            }
            "tools/list" => {
                let id = id?;
                Some(rpc_result(&id, &json!({"tools": tools::definitions()})))
            }
            "tools/call" => {
                let id = id?;
                Some(self.handle_tool_call(&id, &params).await)
            }
            _ => {
                let id = id?;
                Some(rpc_error(
                    &id,
                    -32_601,
                    format!("method not found: {method}"),
                    ErrorClass::Unsupported,
                ))
            }
        }
    }

    async fn handle_tool_call(&self, id: &Value, params: &Value) -> Value {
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
        match tools::call(&self.ctx, name, &args).await {
            Ok(value) => rpc_result(id, &tool_ok(&value)),
            Err(error) => rpc_result(id, &tool_error(&error)),
        }
    }
}

fn initialize_result(params: &Value) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = match requested {
        Some(version) if PROTOCOL_VERSIONS.contains(&version) => version,
        _ => LATEST_PROTOCOL_VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "coding-mcp", "version": env!("CARGO_PKG_VERSION")}
    })
}

fn tool_ok(value: &Value) -> Value {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": value,
        "isError": false
    })
}

fn tool_error(error: &AdapterError) -> Value {
    let body = error.to_json();
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": body,
        "isError": true
    })
}

fn rpc_result(id: &Value, result: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: &Value, code: i64, message: impl Into<String>, class: ErrorClass) -> Value {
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

async fn serve_stdio() -> io::Result<()> {
    let server = Server::new();
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = match &server {
            Ok(server) => server.handle_line(&line).await,
            Err(error) => Some(rpc_error(
                &Value::Null,
                -32_000,
                format!("adapter initialisation failed: {error}"),
                ErrorClass::InfraTransient,
            )),
        };
        let Some(response) = response else {
            continue;
        };
        let serialized = match serde_json::to_string(&response) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("coding-mcp: cannot serialise response: {error}");
                continue;
            }
        };
        stdout.write_all(serialized.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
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
