//! Evidence-bundle and annotation routes. Owned by the AI-boundary wave.
//!
//! Every route is a static-path `POST` with the tenant id in `X-Tenant-Id` (`TenantId`) and a
//! typed JSON body. Evidence bundles are deterministic, bounded and carry no generated prose or
//! model verdict; annotations are append-only with explicit supersede and soft delete.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

#[path = "../annotations.rs"]
pub mod engine;

use engine::types::{
    Annotation, AnnotationIdRequest, CreateAnnotationRequest, DeleteAnnotationResponse,
    EvidenceArchitectureClassificationRequest, EvidenceBugHuntRequest, EvidenceBundle,
    EvidenceInsightsRequest, EvidenceSimilarityRequest, EvidenceTestFailureRequest,
    ListAnnotationsRequest, ListAnnotationsResponse, SupersedeAnnotationRequest,
};

fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Annotation and evidence-bundle routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(evidence_insights))
        .routes(routes!(evidence_bug_hunt))
        .routes(routes!(evidence_test_failure))
        .routes(routes!(evidence_architecture_classification))
        .routes(routes!(evidence_similarity))
        .routes(routes!(create_annotation))
        .routes(routes!(list_annotations))
        .routes(routes!(get_annotation))
        .routes(routes!(delete_annotation))
        .routes(routes!(supersede_annotation))
}

// ─────────────────────────────────────────────────────────────────────────────
// Evidence bundles
// ─────────────────────────────────────────────────────────────────────────────

/// Assemble a deterministic evidence bundle for one insight type over a workspace revision.
///
/// The bundle is versioned (`coding.evidence/1`), bounded, and carries no generated prose or
/// model verdict. Missing source signals are reported as missing/degraded with a reason.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid insight type, id, revision, scope or item cap,
/// `workspace_not_found`/`revision_not_found` (404), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/evidence/insights",
    tag = "evidence",
    params(TenantHeader),
    request_body = EvidenceInsightsRequest,
    responses(
        (status = 200, description = "Deterministic evidence bundle (coding.evidence/1)", body = EvidenceBundle),
        (status = 400, description = "Invalid request, insight type or scope"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or revision not found")
    )
)]
pub async fn evidence_insights(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EvidenceInsightsRequest>, JsonRejection>,
) -> Result<Json<EvidenceBundle>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(engine::insights(&state, &tenant, &req).await?))
}

/// Assemble deterministic bug-hunter findings with source slices and workspace commit log.
///
/// No generated fix is produced.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id, revision, scope, job id or cap, or a non-hunt job,
/// `workspace_not_found`/`revision_not_found`/`AppError::NotFound` (404), and
/// `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/evidence/bug_hunt",
    tag = "evidence",
    params(TenantHeader),
    request_body = EvidenceBugHuntRequest,
    responses(
        (status = 200, description = "Deterministic bug-hunt evidence bundle (coding.evidence/1)", body = EvidenceBundle),
        (status = 400, description = "Invalid request, scope or job kind"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, revision or job not found")
    )
)]
pub async fn evidence_bug_hunt(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EvidenceBugHuntRequest>, JsonRejection>,
) -> Result<Json<EvidenceBundle>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(engine::bug_hunt(&state, &tenant, &req).await?))
}

/// Assemble test-failure evidence: parsed failures, run history, diff, flaky statistics and
/// impact candidates.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id, revision, scope, job id or cap,
/// `workspace_not_found`/`revision_not_found`/`AppError::NotFound` (404), and
/// `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/evidence/test_failure",
    tag = "evidence",
    params(TenantHeader),
    request_body = EvidenceTestFailureRequest,
    responses(
        (status = 200, description = "Deterministic test-failure evidence bundle (coding.evidence/1)", body = EvidenceBundle),
        (status = 400, description = "Invalid request, scope or job"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, revision or job not found")
    )
)]
pub async fn evidence_test_failure(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EvidenceTestFailureRequest>, JsonRejection>,
) -> Result<Json<EvidenceBundle>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(engine::test_failure(&state, &tenant, &req).await?))
}

/// Assemble structural architecture facts plus the closed `ArchiMate` types/layers schema.
///
/// Proposals are recorded via the annotation routes and are never generated here.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id, revision, scope or cap,
/// `workspace_not_found`/`revision_not_found` (404), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/evidence/architecture_classification",
    tag = "evidence",
    params(TenantHeader),
    request_body = EvidenceArchitectureClassificationRequest,
    responses(
        (status = 200, description = "Structural facts with ArchiMate schema (coding.evidence/1)", body = EvidenceBundle),
        (status = 400, description = "Invalid request or scope"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or revision not found")
    )
)]
pub async fn evidence_architecture_classification(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EvidenceArchitectureClassificationRequest>, JsonRejection>,
) -> Result<Json<EvidenceBundle>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::architecture_classification(&state, &tenant, &req).await?,
    ))
}

/// Assemble structural code-duplication facts; semantic clustering is left to the caller.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id, revision, scope or cap,
/// `workspace_not_found`/`revision_not_found` (404), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/evidence/similarity",
    tag = "evidence",
    params(TenantHeader),
    request_body = EvidenceSimilarityRequest,
    responses(
        (status = 200, description = "Structural duplication evidence bundle (coding.evidence/1)", body = EvidenceBundle),
        (status = 400, description = "Invalid request or scope"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or revision not found")
    )
)]
pub async fn evidence_similarity(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EvidenceSimilarityRequest>, JsonRejection>,
) -> Result<Json<EvidenceBundle>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(engine::similarity(&state, &tenant, &req).await?))
}

// ─────────────────────────────────────────────────────────────────────────────
// Annotations
// ─────────────────────────────────────────────────────────────────────────────

/// Create an append-only annotation attached to a workspace revision or a job.
///
/// Proposals (`kind = "proposal"`) must conform to the allowed `ArchiMate` schema. Rows are never
/// overwritten; use `/api/annotations/supersede` for an explicit replacement.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields, target shape, ids or `ArchiMate` content,
/// `workspace_not_found`/`revision_not_found`/`AppError::NotFound` (404),
/// `annotation_limit_exceeded` (409), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/annotations/create",
    tag = "annotations",
    params(TenantHeader),
    request_body = CreateAnnotationRequest,
    responses(
        (status = 201, description = "Annotation created", body = Annotation),
        (status = 400, description = "Invalid request, target or ArchiMate proposal"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, revision or job not found"),
        (status = 409, description = "Annotation limit reached for the target")
    )
)]
pub async fn create_annotation(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateAnnotationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Annotation>), AppError> {
    let req = parse_body(payload)?;
    let annotation = engine::create(&state.pool, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(annotation)))
}

/// List annotations filtered by workspace/revision/job and kind, newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid filter or limit, `workspace_not_found`/`AppError::NotFound`
/// (404), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/annotations/list",
    tag = "annotations",
    params(TenantHeader),
    request_body = ListAnnotationsRequest,
    responses(
        (status = 200, description = "Matching annotations", body = ListAnnotationsResponse),
        (status = 400, description = "Invalid request or limit"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or job not found")
    )
)]
pub async fn list_annotations(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ListAnnotationsRequest>, JsonRejection>,
) -> Result<Json<ListAnnotationsResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::list(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Read one non-deleted annotation by id.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `annotation_not_found` (404), and
/// `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/annotations/get",
    tag = "annotations",
    params(TenantHeader),
    request_body = AnnotationIdRequest,
    responses(
        (status = 200, description = "Annotation", body = Annotation),
        (status = 400, description = "Invalid request or id"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Annotation not found")
    )
)]
pub async fn get_annotation(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<AnnotationIdRequest>, JsonRejection>,
) -> Result<Json<Annotation>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::get(&state.pool, tenant.as_str(), &req.id).await?,
    ))
}

/// Soft-delete an active annotation (`active -> deleted`). Superseded rows answer `409`.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `annotation_not_found` (404),
/// `annotation_superseded` (409), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/annotations/delete",
    tag = "annotations",
    params(TenantHeader),
    request_body = AnnotationIdRequest,
    responses(
        (status = 200, description = "Annotation soft-deleted", body = DeleteAnnotationResponse),
        (status = 400, description = "Invalid request or id"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Annotation not found"),
        (status = 409, description = "Annotation has been superseded")
    )
)]
pub async fn delete_annotation(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<AnnotationIdRequest>, JsonRejection>,
) -> Result<Json<DeleteAnnotationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::delete(&state.pool, tenant.as_str(), &req.id).await?,
    ))
}

/// Explicitly supersede one active annotation with a new annotation row.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields or `ArchiMate` content, `annotation_not_found` (404),
/// `annotation_already_superseded`/`annotation_limit_exceeded` (409), and `AppError::Database`.
#[utoipa::path(
    post,
    path = "/api/annotations/supersede",
    tag = "annotations",
    params(TenantHeader),
    request_body = SupersedeAnnotationRequest,
    responses(
        (status = 201, description = "Replacement annotation created; old row marked superseded", body = Annotation),
        (status = 400, description = "Invalid request or ArchiMate proposal"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Annotation not found"),
        (status = 409, description = "Annotation already superseded or target limit reached")
    )
)]
pub async fn supersede_annotation(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SupersedeAnnotationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Annotation>), AppError> {
    let req = parse_body(payload)?;
    let annotation = engine::supersede(&state.pool, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(annotation)))
}
