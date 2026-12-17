//! HTTP MCP endpoint (`POST /mcp`), disabled unless `CODING_MCP_HTTP` is enabled.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::mcp::http;
use crate::tenant::TenantId;

/// Streamable-HTTP MCP endpoint. Enabled only when `CODING_MCP_HTTP` is truthy; otherwise every
/// method answers 404. Only POST is served (no GET stream, no session DELETE).
pub async fn mcp_endpoint(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(config) = state.mcp_http.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method != Method::POST {
        return method_not_allowed();
    }
    let tenant = match TenantId::from_headers(&headers, state.default_tenant.as_deref()) {
        Ok(tenant) => tenant,
        Err(error) => return error.into_response(),
    };
    http::respond(&config, &state.pool, tenant.as_str(), &headers, &body).await
}

fn method_not_allowed() -> Response {
    let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    response
}
