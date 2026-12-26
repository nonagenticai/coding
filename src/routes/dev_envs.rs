//! Dev-environment routes (`coding.dev_env_spec/1`).
//!
//! Every route is a static-path `POST` with the workspace id in the JSON body, tenant-scoped
//! through `X-Tenant-Id`. U9 exposes resolution only: resolving and recording the closed,
//! bounded spec before any builder Pod or dev container exists. The container lifecycle
//! (`open`/`status`/`close`/`reopen`) belongs to U10.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::dev_env::{self, DevEnvRecord};
use crate::dev_env_build::{self, BuildError, RegistryPolicy};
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
/// definitions). A `workdir` carried on its own (no other spec field) is not a caller
/// definition: it names the directory ecosystem detection inspects.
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
    /// Workspace-relative working directory (`"."` or a validated relative path); on its own it
    /// is the directory ecosystem detection inspects.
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
    /// Explicitly retry a failed Containerfile image build for this content, bypassing the
    /// automatic retry cap and cooldown for one fresh attempt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry: bool,
}

impl ResolveDevEnvRequest {
    /// The caller-supplied definition object, when the request carries any spec field.
    ///
    /// A request whose only spec field is a string `workdir` is not a caller definition (a
    /// definition requires `image`): it is the working-directory hint for ecosystem detection
    /// and yields `None` here. A non-string `workdir` stays a definition so validation names it.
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
        if fields.len() == 1 && fields.get("workdir").is_some_and(Value::is_string) {
            return None;
        }
        if fields.is_empty() {
            None
        } else {
            Some(Value::Object(fields))
        }
    }

    /// The ecosystem-detection working directory: present only when the request carries a
    /// string `workdir` and no other spec field (otherwise `workdir` belongs to the caller
    /// definition, if any).
    #[must_use]
    pub fn detection_workdir(&self) -> Option<&str> {
        if self.definition().is_some() {
            return None;
        }
        self.workdir.as_ref().and_then(Value::as_str)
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
        workdir: req.detection_workdir(),
    };
    let policy = dev_env::DevEnvPolicy::from_env();
    Ok(Json(
        dev_env::resolve(&state.pool, tenant.as_str(), input, &policy, req.retry).await?,
    ))
}

/// What one accepted builder archive produced in the deployment registry.
#[derive(Debug, Serialize, ToSchema)]
pub struct DevEnvBuildUploaded {
    /// Builder job id the capability token belonged to.
    pub job_id: String,
    /// Content-addressed build key (`(tenant_id, content_hash)`).
    pub content_hash: String,
    /// Pullable digest-pinned image reference under the tenant path.
    pub image: String,
    /// Manifest digest (`sha256:<64 hex>`).
    pub image_digest: String,
    /// Manifest digest as confirmed by the registry.
    pub manifest_digest: String,
    /// Number of layers validated and pushed.
    pub layers: usize,
    /// Uploaded archive size in bytes.
    pub archive_bytes: usize,
    /// SHA-256 of the uploaded archive bytes.
    pub archive_sha256: String,
}

/// Validate and push a builder Pod's OCI archive.
///
/// Authenticated only by the per-job capability token in `x-build-token` (minted by the worker
/// for one `dev_env_build` job). The service validates safe layout paths, digest/size/layer
/// caps and the declared base digest, pushes to
/// `<registry>/coding-dev-env/<tenant>/<content-hash>` with the service-held credential, reads
/// back the manifest digest, and records the completed build row.
///
/// # Errors
///
/// `404` for a missing/wrong/expired token, `400` for an invalid archive, `413` when the archive
/// exceeds the cap, `502` when the registry refuses the push, and `503` when the registry client
/// or CA cannot be configured.
#[utoipa::path(
    post,
    path = "/api/jobs/dev-env-build/upload",
    tag = "jobs",
    request_body(content = String, content_type = "application/octet-stream",
                 description = "OCI image layout tar produced by the builder Pod"),
    responses(
        (status = 200, description = "Archive validated, pushed and recorded", body = DevEnvBuildUploaded),
        (status = 400, description = "Invalid OCI archive or builder job"),
        (status = 404, description = "Unknown or expired capability token"),
        (status = 413, description = "Archive over the size cap"),
        (status = 502, description = "Registry refused the push"),
        (status = 503, description = "Registry client or CA unavailable"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear token-check/validate/push/record flow.
pub async fn upload_dev_env_build(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Json<DevEnvBuildUploaded>, AppError> {
    let token = headers
        .get("x-build-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if token.is_empty() {
        return Err(AppError::NotFound("dev env build token".to_owned()));
    }
    let Some((job_id, tenant_id)) = crate::store::dev_env_build_token(&state.pool, token).await?
    else {
        return Err(AppError::NotFound("dev env build token".to_owned()));
    };
    let Some(spec) = dev_env_build::build_job_spec(&state.pool, &tenant_id, &job_id).await? else {
        return Err(AppError::NotFound("dev env build job".to_owned()));
    };
    let limit = dev_env_build::MAX_OCI_ARCHIVE_BYTES;
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        axum::body::to_bytes(request.into_body(), limit + 1),
    )
    .await;
    let body = match read {
        Err(_) => {
            return Err(AppError::RequestTimeout(
                "the OCI archive did not arrive within 300s".to_owned(),
            ));
        }
        Ok(Err(error)) => {
            return Err(AppError::PayloadTooLarge(format!(
                "the OCI archive could not be read in full, or is over the {limit}-byte cap: {error}"
            )));
        }
        Ok(Ok(bytes)) => bytes,
    };
    if body.len() > limit {
        return Err(AppError::PayloadTooLarge(format!(
            "the OCI archive is {} bytes, over the {limit}-byte cap",
            body.len()
        )));
    }
    let Some((_, base_digest)) = spec.base_image.rsplit_once('@') else {
        let message = "builder job base_image is not digest-pinned".to_owned();
        let _ = dev_env_build::mark_job_failed(&state.pool, &tenant_id, &job_id, &message).await;
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_build_invalid",
            message,
        ));
    };
    let oci_image = match dev_env_build::parse_oci_archive(&body, Some(base_digest)) {
        Ok(image) => image,
        Err(error) => {
            let message = error.to_string();
            let _ =
                dev_env_build::mark_job_failed(&state.pool, &tenant_id, &job_id, &message).await;
            let (status, code) = match error {
                BuildError::TooLarge(_) => {
                    (StatusCode::PAYLOAD_TOO_LARGE, "dev_env_build_too_large")
                }
                BuildError::Invalid(_) | BuildError::Io(_) => {
                    (StatusCode::BAD_REQUEST, "dev_env_build_invalid")
                }
            };
            return Err(AppError::coded(status, code, message));
        }
    };
    let policy = RegistryPolicy::from_env()?;
    let repository = dev_env_build::repository_for(&tenant_id, &spec.content_hash);
    let manifest_digest =
        match dev_env_build::push_oci_image(&policy, &repository, &oci_image).await {
            Ok(digest) => digest,
            Err(error) => {
                let message = error.to_string();
                let _ = dev_env_build::mark_job_failed(&state.pool, &tenant_id, &job_id, &message)
                    .await;
                return Err(error);
            }
        };
    let image =
        dev_env_build::image_reference(&policy, &tenant_id, &spec.content_hash, &manifest_digest);
    dev_env_build::record_completed(
        &state.pool,
        &tenant_id,
        &spec.content_hash,
        &spec.base_image,
        &spec.containerfile,
        &image,
        &manifest_digest,
    )
    .await?;
    Ok(Json(DevEnvBuildUploaded {
        content_hash: spec.content_hash,
        image,
        image_digest: manifest_digest.clone(),
        manifest_digest,
        layers: oci_image.layers.len(),
        archive_bytes: body.len(),
        archive_sha256: crate::workspace::sha256_hex(&body),
        job_id,
    }))
}

/// Dev-environment routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(resolve_dev_env))
        .routes(routes!(upload_dev_env_build))
}
