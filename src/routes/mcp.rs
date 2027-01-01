//! HTTP MCP endpoint (`POST /mcp`), disabled unless `CODING_MCP_HTTP` is enabled.

use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::mcp::http;
use crate::tenant::TenantId;

/// Maximum accepted `POST /mcp` request body: the workspace request cap plus 2 MiB of JSON-RPC
/// envelope slack (413 above it), so a max-size `workspace_apply` fits through the MCP transport.
pub(crate) const MAX_BODY_BYTES: usize =
    crate::limits::MAX_WORKSPACE_REQUEST_BYTES + 2 * 1024 * 1024;

/// Response header on every `/mcp` response carrying [`crate::BUILD_VERSION`], so an MCP client
/// can read the deployed build from headers without parsing the JSON-RPC body.
pub const BUILD_HEADER: &str = "x-coding-build";

/// Streamable-HTTP MCP endpoint. Enabled only when `CODING_MCP_HTTP` is truthy; otherwise every
/// method answers 404 before the tenant is extracted or the body is read or limited. Only POST is
/// served (no GET stream, no session DELETE).
///
/// Every response — success or error, including the disabled 404 and the 405 — carries the
/// `x-coding-build` header naming the build that served it.
pub async fn mcp_endpoint(State(state): State<AppState>, request: Request) -> Response {
    let mut response = respond(state, request).await;
    response.headers_mut().insert(
        HeaderName::from_static(BUILD_HEADER),
        HeaderValue::from_static(crate::BUILD_VERSION),
    );
    response
}

async fn respond(state: AppState, request: Request) -> Response {
    let Some(config) = state.mcp_http.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if request.method() != Method::POST {
        return method_not_allowed();
    }
    let headers = request.headers().clone();
    let tenant = match TenantId::from_headers(
        &headers,
        state.default_tenant.as_deref(),
        &state.admitted_tenants,
    ) {
        Ok(tenant) => tenant,
        Err(error) => return error.into_response(),
    };
    let body = match Bytes::from_request(request, &state).await {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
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
