//! Stateless Streamable-HTTP MCP transport (`POST /mcp`).
//!
//! Every request is self-contained: the client repeats `_meta` protocol version and client
//! capabilities (SEP-2567/2575 and the SEP-2663 tasks extension) and the server keeps no session.
//! Tool calls loop back to this service's own HTTP API with only the inbound tenant header, and
//! MCP state lives in the per-tenant Postgres tables.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::PgPool;

use super::error::ErrorClass;
use super::filter::{TOOLS_HEADER, ToolFilter};
use super::protocol::{
    Incoming, PROTOCOL_VERSIONS, Session, classify_http_message, handle_request,
    initialize_response, rpc_error, unsupported_protocol_version,
};
use super::tasks::{TASK_EXTENSION, TASK_PROTOCOL_VERSION};
use super::tools::Context;

/// Protocol version assumed for a request carrying neither `_meta` nor the protocol header.
///
/// This transport's own resolution is already era-safe: an unsupported `_meta` or header version
/// is refused with 400 rather than answered, and the guess below is legacy-era. It must stay
/// strictly below the modern era boundary on `protocol::MODERN_PROTOCOL_VERSION`. Answering a
/// legacy request with a modern-only revision is the defect the shared `initialize` fallback in
/// `protocol` exists to prevent, and this transport's `initialize` branch shares that fallback.
const LEGACY_PROTOCOL_VERSION: &str = "2025-03-26";
const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const META_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";

/// Runtime configuration for the HTTP MCP transport, built once at startup.
#[derive(Debug, Clone)]
pub struct McpHttpConfig {
    pub(crate) client: reqwest::Client,
    pub(crate) base_url: String,
    pub(crate) poll_interval: Duration,
    pub(crate) tasks_enabled: bool,
    pub(crate) task_ttl_ms: u64,
    /// Default tool surface (`CODING_MCP_TOOLS`); an `X-Coding-Mcp-Tools` request header
    /// overrides it for that one request.
    pub(crate) tool_filter: ToolFilter,
}

impl McpHttpConfig {
    #[must_use]
    pub fn new(
        client: reqwest::Client,
        base_url: String,
        poll_interval: Duration,
        tasks_enabled: bool,
        task_ttl_ms: u64,
        tool_filter: ToolFilter,
    ) -> Self {
        Self {
            client,
            base_url,
            poll_interval,
            tasks_enabled,
            task_ttl_ms,
            tool_filter,
        }
    }
}

/// The loopback base URL derived from `BIND_ADDR`: wildcard and loopback binds use `127.0.0.1`
/// (or `[::1]` for IPv6), and any other bind keeps its address.
#[must_use]
pub fn default_base_url(bind_addr: SocketAddr) -> String {
    let port = bind_addr.port();
    match bind_addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() || ip.is_loopback() => {
            format!("http://127.0.0.1:{port}")
        }
        IpAddr::V4(ip) => format!("http://{ip}:{port}"),
        IpAddr::V6(ip) if ip.is_unspecified() || ip == Ipv6Addr::LOCALHOST => {
            format!("http://[::1]:{port}")
        }
        IpAddr::V6(ip) => format!("http://[{ip}]:{port}"),
    }
}

/// Validate the HTTP framing and dispatch one MCP message.
pub(crate) async fn respond(
    config: &McpHttpConfig,
    pool: &PgPool,
    tenant: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Response {
    if !content_type_is_json(headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if !accepts_json(headers) {
        return StatusCode::NOT_ACCEPTABLE.into_response();
    }
    let header_version = match protocol_header(headers) {
        Ok(version) => version,
        Err(message) => return protocol_error(&Value::Null, message),
    };
    if let Some(version) = header_version
        && !PROTOCOL_VERSIONS.contains(&version)
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            &unsupported_protocol_version(&Value::Null, version),
        );
    }
    let tool_filter = match tool_filter_header(headers) {
        Ok(Some(filter)) => filter,
        Ok(None) => config.tool_filter.clone(),
        Err(message) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &rpc_error(&Value::Null, -32_602, message, ErrorClass::InvalidArgument),
            );
        }
    };
    let Ok(text) = std::str::from_utf8(body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &rpc_error(
                &Value::Null,
                -32_700,
                "parse error",
                ErrorClass::InvalidArgument,
            ),
        );
    };
    match classify_http_message(text) {
        Incoming::Ignore => json_response(
            StatusCode::BAD_REQUEST,
            &rpc_error(
                &Value::Null,
                -32_600,
                "invalid request",
                ErrorClass::InvalidArgument,
            ),
        ),
        Incoming::Invalid(error) => json_response(StatusCode::BAD_REQUEST, &error),
        Incoming::Notification { params, .. } => {
            if let Err(rejection) = resolve_version(&params, header_version) {
                return version_rejection_response(&Value::Null, rejection);
            }
            StatusCode::ACCEPTED.into_response()
        }
        Incoming::Request { id, method, params } => {
            if method == "initialize" {
                if let Some(header_value) = header_version {
                    let requested = params.get("protocolVersion").and_then(Value::as_str);
                    if requested != Some(header_value) {
                        return protocol_error(
                            &id,
                            "MCP-Protocol-Version does not match params.protocolVersion",
                        );
                    }
                }
                let ctx = Context::for_http(config, tenant, pool.clone(), tool_filter);
                let (_session, response) = initialize_response(&ctx, &id, &params);
                return json_response(StatusCode::OK, &response);
            }
            let (version, client_tasks) = match resolve_version(&params, header_version) {
                Ok(resolved) => resolved,
                Err(rejection) => return version_rejection_response(&id, rejection),
            };
            let session = Session {
                task_capable: config.tasks_enabled
                    && version == TASK_PROTOCOL_VERSION
                    && client_tasks,
                protocol_version: version,
            };
            let ctx = Context::for_http(config, tenant, pool.clone(), tool_filter);
            let response = handle_request(&ctx, &method, &id, &params, &session).await;
            json_response(StatusCode::OK, &response)
        }
    }
}

/// Why a protocol version was rejected.
#[derive(Debug)]
enum VersionRejection {
    /// The requested version is not served — answer with `-32022`.
    Unsupported(String),
    /// A framing mismatch (header vs `_meta`) — answer with `-32600`.
    Mismatch(&'static str),
}

/// Resolve the request's protocol version and whether the client declared the tasks extension.
fn resolve_version(
    params: &Value,
    header_version: Option<&str>,
) -> Result<(String, bool), VersionRejection> {
    let meta = params.get("_meta");
    let meta_version = meta
        .and_then(|meta| meta.get(META_VERSION_KEY))
        .and_then(Value::as_str);
    if let Some(version) = meta_version {
        if !PROTOCOL_VERSIONS.contains(&version) {
            return Err(VersionRejection::Unsupported(version.to_owned()));
        }
        if let Some(header_value) = header_version
            && header_value != version
        {
            return Err(VersionRejection::Mismatch(
                "MCP-Protocol-Version does not match _meta protocolVersion",
            ));
        }
    }
    let version = meta_version
        .or(header_version)
        .unwrap_or(LEGACY_PROTOCOL_VERSION)
        .to_owned();
    let client_tasks = meta
        .and_then(|meta| meta.get(META_CAPABILITIES_KEY))
        .and_then(|capabilities| capabilities.get("extensions"))
        .and_then(Value::as_object)
        .is_some_and(|extensions| extensions.contains_key(TASK_EXTENSION));
    Ok((version, client_tasks))
}

fn content_type_is_json(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    text.split(';')
        .next()
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
}

fn accepts_json(headers: &HeaderMap) -> bool {
    let values = headers.get_all(header::ACCEPT);
    if values.iter().next().is_none() {
        return true;
    }
    values.iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',').any(|item| {
                let essence = item.split(';').next().unwrap_or("").trim();
                essence.eq_ignore_ascii_case("application/json")
                    || essence.eq_ignore_ascii_case("*/*")
            })
        })
    })
}

fn protocol_header(headers: &HeaderMap) -> Result<Option<&str>, &'static str> {
    let Some(value) = headers.get(PROTOCOL_VERSION_HEADER) else {
        return Ok(None);
    };
    value
        .to_str()
        .map(Some)
        .map_err(|_| "invalid MCP-Protocol-Version header")
}

/// The per-request tool filter from `X-Coding-Mcp-Tools`, when the header is present.
fn tool_filter_header(headers: &HeaderMap) -> Result<Option<ToolFilter>, String> {
    let Some(value) = headers.get(TOOLS_HEADER) else {
        return Ok(None);
    };
    let Ok(text) = value.to_str() else {
        return Err(format!("{TOOLS_HEADER}: header is not valid UTF-8"));
    };
    ToolFilter::parse(Some(text))
        .map(Some)
        .map_err(|message| format!("{TOOLS_HEADER}: {message}"))
}

fn protocol_error(id: &Value, message: impl Into<String>) -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        &rpc_error(id, -32_600, message, ErrorClass::InvalidArgument),
    )
}

/// Map a [`VersionRejection`] to the HTTP response.
///
/// `Unsupported` produces the spec-recognised `-32022` `UnsupportedProtocolVersionError` so a
/// modern client knows the server is modern and retries with a supported version. `Mismatch`
/// stays a generic `-32600` invalid-request error.
fn version_rejection_response(id: &Value, rejection: VersionRejection) -> Response {
    match rejection {
        VersionRejection::Unsupported(requested) => json_response(
            StatusCode::BAD_REQUEST,
            &unsupported_protocol_version(id, &requested),
        ),
        VersionRejection::Mismatch(message) => protocol_error(id, message),
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_owned());
    (status, [(header::CONTENT_TYPE, "application/json")], text).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn default_base_url_maps_wildcard_and_loopback_binds() {
        let cases = [
            ("0.0.0.0:8080", "http://127.0.0.1:8080"),
            ("127.0.0.1:8687", "http://127.0.0.1:8687"),
            ("10.0.0.5:9000", "http://10.0.0.5:9000"),
            ("[::]:8080", "http://[::1]:8080"),
            ("[::1]:8687", "http://[::1]:8687"),
            ("[fd00::1]:9000", "http://[fd00::1]:9000"),
        ];
        for (addr, expected) in cases {
            let addr: SocketAddr = addr.parse().expect("socket addr");
            assert_eq!(default_base_url(addr), expected, "{addr}");
        }
    }

    #[test]
    fn content_type_and_accept_follow_the_http_contract() {
        let mut headers = HeaderMap::new();
        assert!(!content_type_is_json(&headers));
        assert!(accepts_json(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(content_type_is_json(&headers));
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!content_type_is_json(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("APPLICATION/JSON"),
        );
        assert!(content_type_is_json(&headers));

        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(accepts_json(&headers));
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        assert!(accepts_json(&headers));
        headers.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        assert!(accepts_json(&headers));
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("text/event-stream"),
        );
        assert!(!accepts_json(&headers));
        headers.insert(header::ACCEPT, HeaderValue::from_static("text/plain"));
        assert!(!accepts_json(&headers));
    }

    #[test]
    fn tool_filter_header_is_optional_and_validated() {
        let mut headers = HeaderMap::new();
        assert_eq!(tool_filter_header(&headers).unwrap(), None);
        headers.insert(TOOLS_HEADER, HeaderValue::from_static("fixed"));
        assert_eq!(
            tool_filter_header(&headers).unwrap(),
            Some(ToolFilter::parse(Some("fixed")).unwrap())
        );
        headers.insert(TOOLS_HEADER, HeaderValue::from_static("fixed,workspace"));
        let filter = tool_filter_header(&headers).unwrap().unwrap();
        assert!(filter.includes_fixed());
        assert!(filter.allows("coding_action_workspace_create"));
        assert!(!filter.allows("coding_action_job_test"));
        headers.insert(TOOLS_HEADER, HeaderValue::from_static("bogus"));
        let error = tool_filter_header(&headers).unwrap_err();
        assert!(error.contains("unknown token \"bogus\""), "{error}");
    }

    #[test]
    fn resolve_version_prefers_meta_and_rejects_mismatches() {
        let params = serde_json::json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": {"io.modelcontextprotocol/tasks": {}}
                }
            }
        });
        let (version, tasks) = resolve_version(&params, Some("2026-07-28")).unwrap();
        assert_eq!(version, "2026-07-28");
        assert!(tasks);
        assert!(resolve_version(&params, Some("2025-03-26")).is_err());
        assert!(resolve_version(&serde_json::json!({}), None).is_ok());
        let (legacy, tasks) = resolve_version(&serde_json::json!({}), None).unwrap();
        assert_eq!(legacy, LEGACY_PROTOCOL_VERSION);
        assert!(!tasks);
        let unsupported = serde_json::json!({
            "_meta": {"io.modelcontextprotocol/protocolVersion": "1999-01-01"}
        });
        assert!(resolve_version(&unsupported, None).is_err());
    }
}
