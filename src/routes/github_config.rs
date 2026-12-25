//! Tenant-scoped GitHub App configuration and allowlists (U14).
//!
//! `POST /api/github/config/save` stores one tenant's App installation and repository allowlists;
//! `POST /api/github/config/get` reads them back. Both are tenant-scoped through `X-Tenant-Id`.
//! Responses carry the `private_key_ref` reference and never key material.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};
use crate::tenant_github::{self, ConfigView, SaveConfig};

fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// `POST /api/github/config/get` request (the tenant comes from `X-Tenant-Id`).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GetTenantGithubConfigRequest {}

/// Save one tenant's GitHub App installation configuration and allowlists.
///
/// The App and installation ids must be numeric, the private-key reference must resolve to an
/// RSA key inside the tenant's own key directory (`<CODING_GITHUB_TENANT_KEY_ROOT>/<tenant>/`)
/// or its own `env:` variable, the state must be `active` or `disabled`, and every allowlist
/// entry must be a valid repository pattern (`owner/name`, `owner/*`, `*` or `*/*`) or
/// organisation login. The response returns the reference, ids, state and allowlists; key
/// material is never returned or logged.
///
/// # Errors
///
/// `400 github_app_config_invalid` for an invalid field, `401` without a valid tenant, and
/// database errors.
#[utoipa::path(
    post,
    path = "/api/github/config/save",
    tag = "github",
    params(TenantHeader),
    request_body = SaveConfig,
    responses(
        (status = 200, description = "Saved tenant GitHub App configuration", body = ConfigView),
        (status = 400, description = "Invalid configuration field, key reference or allowlist entry"),
        (status = 401, description = "Missing or invalid tenant"),
    )
)]
pub async fn save_config(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SaveConfig>, JsonRejection>,
) -> Result<Json<ConfigView>, AppError> {
    let req = parse_body(payload)?;
    let view = tenant_github::save_config(
        &state.pool,
        tenant.as_str(),
        &req,
        state.github_key_root.as_deref(),
    )
    .await?;
    Ok(Json(view))
}

/// Read one tenant's GitHub App configuration and allowlists.
///
/// # Errors
///
/// `404 github_app_config_not_found` when the tenant has no configuration, `401` without a valid
/// tenant, and database errors.
#[utoipa::path(
    post,
    path = "/api/github/config/get",
    tag = "github",
    params(TenantHeader),
    request_body = GetTenantGithubConfigRequest,
    responses(
        (status = 200, description = "Tenant GitHub App configuration", body = ConfigView),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "No configuration for this tenant"),
    )
)]
pub async fn get_config(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GetTenantGithubConfigRequest>, JsonRejection>,
) -> Result<Json<ConfigView>, AppError> {
    let _: GetTenantGithubConfigRequest = parse_body(payload)?;
    let view = tenant_github::get_config_view(&state.pool, tenant.as_str()).await?;
    Ok(Json(view))
}

/// Tenant GitHub configuration routes.
#[must_use]
pub fn router() -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::routes;
    utoipa_axum::router::OpenApiRouter::new()
        .routes(routes!(save_config))
        .routes(routes!(get_config))
}
