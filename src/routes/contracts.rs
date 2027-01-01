//! Contract-scanning routes. Owned by the contracts wave; mounted from `src/lib.rs` through
//! [`router`] so adding handlers needs no shared-file edit.
//!
//! * `POST /api/contracts/scan` — submit a `contract` job through the shared job submission
//!   path (`POST /api/jobs` validation, tenant scoping, idempotency and store). Returns the
//!   queued job with its id and status.
//! * `POST /api/contracts/capabilities` — report the supported contract modes, the output
//!   document schema (`coding.contracts/1`) and the input expectations of the scan route.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::contracts::{
    CONTRACT_SCHEMA, ContractMode, ContractSpec, MAX_CONTRACT_PATH_BYTES, MAX_CONTRACT_PATHS,
};
use crate::domain::{CreateJobRequest, Job, JobInput, JobKind, NamedSource, Profile, Source};
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

/// Default timeout of a contract job, matching `POST /api/jobs`.
const DEFAULT_TIMEOUT_SECONDS: u32 = 900;
/// Largest timeout accepted by the job contract.
const MAX_TIMEOUT_SECONDS: u32 = 86_400;
/// Source kinds a contract job accepts, matching the capabilities document.
const SOURCE_KINDS: &[&str] = &["inline", "upload", "workspace", "git"];

fn default_timeout_seconds() -> u32 {
    DEFAULT_TIMEOUT_SECONDS
}

/// Parse a JSON body, turning rejection details into the service's error envelope.
fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Parse a job-submission body; a malformed body uses the same `invalid_job_input` code as
/// `POST /api/jobs`.
fn parse_job_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_job_input",
            rejection.body_text(),
        )),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Request / response types
// ─────────────────────────────────────────────────────────────────────────────

/// Body of `POST /api/contracts/scan`: one `contract` job.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractScanRequest {
    /// Where the code comes from: a workspace `{kind:"workspace", id}`, an uploaded archive
    /// `{kind:"upload", id}`, a git clone `{kind:"git", url, ref}` or inline files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// Multi-source form (mutually exclusive with `source`); each named source is scanned with
    /// the same contract mode and paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<NamedSource>,
    /// Contract family to evaluate: `check`, `dead_surface`, `flow` or `graphql`.
    pub mode: ContractMode,
    /// Relative source paths the contract covers; empty means the whole tree (at most 100).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Optional toolchain profile (defaults to `rust`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// Replay with the same key returns the original job for this tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Job timeout in seconds, 1..=86400 (default 900).
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u32,
}

/// Body of `POST /api/contracts/capabilities`; empty, present so the route is a typed POST like
/// every other static route.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractCapabilitiesRequest {}

/// One contract mode the service can evaluate.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContractModeInfo {
    /// Wire spelling accepted in `mode`.
    pub name: String,
    /// What the mode checks and what it does not prove.
    pub description: String,
    /// Output document schema attached to the job result for this mode.
    pub output_schema: String,
}

/// Input expectations of `POST /api/contracts/scan`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContractInputExpectations {
    /// Whether `source` or `sources` is required.
    pub requires_source: bool,
    /// Source kinds the route accepts.
    pub source_kinds: Vec<String>,
    /// Whether `mode` is required (and validated against the supported modes).
    pub mode_required: bool,
    /// Maximum relative paths in `paths`.
    pub paths_max: usize,
    /// Maximum bytes in one relative path.
    pub path_max_bytes: usize,
    /// Default timeout when `timeout_seconds` is omitted.
    pub default_timeout_seconds: u32,
    /// Largest accepted `timeout_seconds`.
    pub max_timeout_seconds: u32,
    /// Whether `idempotency_key` is accepted for replay-safe submission.
    pub idempotency_key: bool,
}

/// Capabilities of the contract scanning surface.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContractCapabilities {
    /// Supported contract modes in catalog order.
    pub modes: Vec<ContractModeInfo>,
    /// Schema identifier of the typed contract report (`coding.contracts/1`).
    pub output_schema: String,
    /// Input expectations of `POST /api/contracts/scan`.
    pub input: ContractInputExpectations,
}

fn contract_capabilities_doc() -> ContractCapabilities {
    let modes = vec![
        ContractModeInfo {
            name: "check".to_owned(),
            description: "Compare Python and TS/JS/Svelte client calls against FastAPI routes, \
                          Pydantic models and OpenAPI specs: route path, method, request and \
                          response fields, query parameters and status codes. Dynamic paths and \
                          parse errors are reported honestly, never read as a clean pass."
                .to_owned(),
            output_schema: CONTRACT_SCHEMA.to_owned(),
        },
        ContractModeInfo {
            name: "dead_surface".to_owned(),
            description: "Reconcile declared routes and GraphQL surface against attributed \
                          consumers, the allowlist and the committed ratchet baseline; report \
                          consumed, allowlisted, dead and supergraph-only routes."
                .to_owned(),
            output_schema: CONTRACT_SCHEMA.to_owned(),
        },
        ContractModeInfo {
            name: "flow".to_owned(),
            description: "Check declared producer/consumer model edges (contracts/flow.json) \
                          for missing fields, dropped required fields and incompatible type \
                          annotations."
                .to_owned(),
            output_schema: CONTRACT_SCHEMA.to_owned(),
        },
        ContractModeInfo {
            name: "graphql".to_owned(),
            description: "Parse GraphQL operation documents and validate them against the SDL \
                          schema or federated supergraph: unknown fields and arguments, missing \
                          required arguments, variable type positions and parse errors."
                .to_owned(),
            output_schema: CONTRACT_SCHEMA.to_owned(),
        },
    ];
    ContractCapabilities {
        modes,
        output_schema: CONTRACT_SCHEMA.to_owned(),
        input: ContractInputExpectations {
            requires_source: true,
            source_kinds: SOURCE_KINDS.iter().map(|kind| (*kind).to_owned()).collect(),
            mode_required: true,
            paths_max: MAX_CONTRACT_PATHS,
            path_max_bytes: MAX_CONTRACT_PATH_BYTES,
            default_timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            max_timeout_seconds: MAX_TIMEOUT_SECONDS,
            idempotency_key: true,
        },
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// Submit a `contract` job through the shared job store and return the queued job.
///
/// The route builds the same closed `JobInput` (`source`/`sources` + `contract {mode, paths}`)
/// that `POST /api/jobs` accepts and delegates to the same handler, so validation, tenant
/// scoping, idempotency, source ownership and the 202 response shape cannot drift.
///
/// # Errors
///
/// `invalid_job_input` (400) for a malformed body or invalid contract spec/source,
/// `unauthorized` (401) without a tenant, `not_found` / `workspace_not_found` (404) for a
/// foreign or missing source, and `AppError::Database` when persistence fails.
#[utoipa::path(
    post,
    path = "/api/contracts/scan",
    tag = "contracts",
    params(TenantHeader),
    request_body = ContractScanRequest,
    responses(
        (status = 202, description = "Contract job accepted", body = Job),
        (status = 400, description = "Invalid request, contract spec or source"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Referenced source or workspace not found")
    )
)]
pub async fn scan_contracts(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ContractScanRequest>, JsonRejection>,
) -> Response {
    let req = match parse_job_body(payload) {
        Ok(req) => req,
        Err(error) => return error.into_response(),
    };
    let input = JobInput {
        profile: req.profile.unwrap_or_default(),
        source: req.source,
        sources: req.sources,
        contract: Some(ContractSpec {
            mode: req.mode,
            paths: req.paths,
        }),
        ..JobInput::default()
    };
    let request = CreateJobRequest {
        kind: JobKind::Contract,
        input,
        idempotency_key: req.idempotency_key,
        timeout_seconds: req.timeout_seconds,
        context: None,
        tier: None,
    };
    crate::routes::jobs::create_job(State(state), tenant, Ok(Json(request))).await
}

/// Report the supported contract modes, output schema and input expectations.
///
/// # Errors
///
/// `invalid_request` (400) for a malformed body, and `unauthorized` (401) without a tenant.
#[utoipa::path(
    post,
    path = "/api/contracts/capabilities",
    tag = "contracts",
    params(TenantHeader),
    request_body = ContractCapabilitiesRequest,
    responses(
        (status = 200, description = "Contract scanning capabilities", body = ContractCapabilities),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing or invalid tenant")
    )
)]
pub async fn contract_capabilities(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<ContractCapabilitiesRequest>, JsonRejection>,
) -> Result<Json<ContractCapabilities>, AppError> {
    let _req = parse_body(payload)?;
    Ok(Json(contract_capabilities_doc()))
}

/// Contract routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(scan_contracts))
        .routes(routes!(contract_capabilities))
}
