//! `GET /api/actions` (the machine-readable action catalog) and `POST /api/actions/build`
//! (the server-side typed request builder the web console calls before submitting).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value};
use utoipa::ToSchema;

use crate::action_catalog::{self, ActionCatalog};
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

/// Every runnable capability, grouped, with typed field descriptors and its execution target.
///
/// The catalog is static (compiled-in); no tenant or database read is involved, but the route
/// requires the trusted tenant header like every other route.
#[utoipa::path(
    get,
    path = "/api/actions",
    tag = "actions",
    params(TenantHeader),
    responses(
        (status = 200, description = "Action catalog", body = serde_json::Value),
        (status = 401, description = "Missing or invalid tenant")
    )
)]
pub async fn actions(_tenant: TenantId) -> Json<ActionCatalog> {
    Json(action_catalog::catalog())
}

/// The body of `POST /api/actions/build`: one action id and its typed field values.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildActionRequest {
    /// Catalog action id, e.g. `job.test` or `workspace.apply`.
    pub action_id: String,
    /// Field values keyed by the descriptor names in the catalog.
    #[serde(default)]
    pub fields: Map<String, Value>,
}

/// Validate field values against the action's catalog entry and return the typed HTTP request
/// the console should submit (`method`, `path`, `body`).
///
/// # Errors
///
/// `400 invalid_action` for an unknown action id, `400 invalid_action_fields` for an unknown,
/// missing, mistyped or out-of-range field, and `400 invalid_request` for a malformed body.
#[utoipa::path(
    post,
    path = "/api/actions/build",
    tag = "actions",
    params(TenantHeader),
    request_body = BuildActionRequest,
    responses(
        (status = 200, description = "Typed request to submit", body = serde_json::Value),
        (status = 400, description = "Invalid action id, fields or body"),
        (status = 401, description = "Missing or invalid tenant")
    )
)]
pub async fn build_action(
    _tenant: TenantId,
    payload: Result<Json<BuildActionRequest>, JsonRejection>,
) -> Response {
    let Json(request) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            return AppError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            )
            .into_response();
        }
    };
    let Some(entry) = action_catalog::find(&request.action_id) else {
        return AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_action",
            format!("unknown action id {:?}", request.action_id),
        )
        .into_response();
    };
    match entry.build_request(&request.fields) {
        Ok(built) => Json(built).into_response(),
        Err(error) => AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_action_fields",
            error.to_string(),
        )
        .into_response(),
    }
}
