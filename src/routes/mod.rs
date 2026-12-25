pub mod actions;
pub mod annotations;
pub mod artifacts;
pub mod capabilities;
pub mod contracts;
pub mod dev_containers;
pub mod dev_envs;
pub mod git;
pub mod github;
pub mod github_config;
pub mod health;
pub mod jobs;
pub mod mcp;
pub mod packages;
pub mod projects;
pub mod security;
pub mod sessions;
pub mod sources;
pub mod testing;
pub mod validation;
pub mod webhooks;
pub mod workspaces;

use axum::Json;

/// The served `OpenAPI` document. Not registered through `routes!` (that would document the
/// document endpoint recursively); clients fetch it from here. Mounted at both
/// `/api/openapi.json` (the original path) and `/docs/openapi.json` (the docs path the edge
/// already exempts on internal hosts), one handler so the two can never differ.
#[utoipa::path(
    get,
    path = "/api/openapi.json",
    tag = "meta",
    responses((status = 200, description = "OpenAPI 3 document"))
)]
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(crate::openapi())
}
