//! Dev-environment routes (`coding.dev_env_spec/1`).
//!
//! Every route is a static-path `POST` with the workspace id in the JSON body, tenant-scoped
//! through `X-Tenant-Id`. U9 exposes resolution only: resolving and recording the closed,
//! bounded spec before any builder Pod or dev container exists. The container lifecycle
//! (`open`/`status`/`close`/`reopen`) belongs to U10.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::dev_env::{self, DevEnvRecord};
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Resolve the workspace's dev environment.
///
/// The request carries `workspace_id`, an optional `revision` pin, the optional caller-supplied
/// definition fields (same closed shape as `.coding/dev-env.json`), and the `override`/`reason`
/// pair needed to replace a repository manifest. Spec fields are typed as JSON so the resolver
/// can name the exact offending field in a typed 400 (identical bounds for manifest and caller
/// definitions).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveDevEnvRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Allowlisted image reference pinned by digest (`name@sha256:<64 hex>`); with `build`, the
    /// allowlisted base image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<Value>,
    /// Optional Containerfile build `{containerfile, context?, args?[]}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<Value>,
    /// Toolchain names declared for `doctor`/display (at most 16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchains: Option<Value>,
    /// Setup commands `{argv, cwd?, timeout?}` run once at first container start (at most 20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<Value>,
    /// Loopback services `{name, argv, port?, ready_path?, env_names?, max_lifetime?}` (at most 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Value>,
    /// Non-secret environment entries `{name, value}` (at most 32; secret-shaped names refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Value>,
    /// Resource bounds `{cpu, memory_mi, disk_gi}` within deployment bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Value>,
    /// Workspace-relative working directory (`"."` or a validated relative path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<Value>,
    /// Exposed loopback ports (at most 8; 1024..=65535, never 8000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Value>,
    /// Repository-declared fast-gate recipes `{fast: [{name, argv, cwd?, timeout?}]}` (at most 16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gates: Option<Value>,
    /// Replace a repository manifest with this caller definition (requires `reason`).
    #[serde(rename = "override", default, skip_serializing_if = "Option::is_none")]
    pub override_enabled: Option<bool>,
    /// Why a caller definition replaces the repository manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ResolveDevEnvRequest {
    /// The caller-supplied definition object, when the request carries any spec field.
    #[must_use]
    pub fn definition(&self) -> Option<Value> {
        let mut fields = Map::new();
        let candidates: [(&str, Option<&Value>); 10] = [
            ("image", self.image.as_ref()),
            ("build", self.build.as_ref()),
            ("toolchains", self.toolchains.as_ref()),
            ("setup", self.setup.as_ref()),
            ("services", self.services.as_ref()),
            ("env", self.env.as_ref()),
            ("resources", self.resources.as_ref()),
            ("workdir", self.workdir.as_ref()),
            ("ports", self.ports.as_ref()),
            ("gates", self.gates.as_ref()),
        ];
        for (name, value) in candidates {
            if let Some(value) = value {
                fields.insert(name.to_owned(), value.clone());
            }
        }
        if fields.is_empty() {
            None
        } else {
            Some(Value::Object(fields))
        }
    }
}

/// Resolve the dev environment for a workspace from the repository manifest, a caller definition
/// or ecosystem detection, and record the resolved `coding.dev_env_spec/1` with its provenance.
///
/// # Errors
///
/// `workspace_not_found`/`revision_not_found` (404); `dev_env_invalid`,
/// `dev_env_not_defined`, `dev_env_ambiguous`, `dev_env_image_not_allowed` or
/// `dev_env_override_required` (400); and database failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/resolve",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = ResolveDevEnvRequest,
    responses(
        (status = 200, description = "Resolved dev-environment spec", body = DevEnvRecord),
        (status = 400, description = "Invalid, over-cap, unallowlisted or undefined dev environment"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or revision not found"),
    )
)]
pub async fn resolve_dev_env(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ResolveDevEnvRequest>, JsonRejection>,
) -> Result<Json<DevEnvRecord>, AppError> {
    let req = parse_body(payload)?;
    let definition = req.definition();
    let input = dev_env::ResolveInput {
        workspace_id: &req.workspace_id,
        revision: req.revision,
        definition,
        override_enabled: req.override_enabled.unwrap_or(false),
        reason: req.reason.as_deref(),
    };
    let policy = dev_env::DevEnvPolicy::from_env();
    Ok(Json(
        dev_env::resolve(&state.pool, tenant.as_str(), input, &policy).await?,
    ))
}

/// Dev-environment routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(resolve_dev_env))
}
