//! Complete report artifact transport: narrow upload (per-job capability token) and tenant
//! fetch for the full duplication report (`coding.duplication/6`; `/2`–`/5` accepted for legacy runners).
//!
//! The upload body carries standard base64 of the gzip-compressed UTF-8 JSON report; `sha256`
//! is over the uncompressed JSON. The routes are bounded: at most
//! [`crate::domain::MAX_JOB_ARTIFACT_COMPRESSED_BYTES`] compressed and
//! [`crate::domain::MAX_JOB_ARTIFACT_UNCOMPRESSED_BYTES`] uncompressed.

use std::io::Read;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

/// Artifact kinds accepted by this transport.
///
/// `runner_log` is the retained Pod log of a job that ran in a Pod (`coding.log/1`): `{"format":
/// "coding.log/1","truncated":bool,"log":"..."}`. It is written by the worker through the store
/// before the Pod is deleted and fetched through the same tenant-scoped route.
const KNOWN_ARTIFACT_KINDS: &[&str] = &[
    "duplication_report",
    "clean_code_findings_design",
    "clean_code_findings_documentation",
    "clean_code_findings_data_architecture",
    "clean_code_findings_tests",
    "runner_log",
];
/// Formats accepted by this transport.
const KNOWN_ARTIFACT_FORMATS: &[&str] = &[
    "coding.duplication/2",
    "coding.duplication/3",
    "coding.duplication/4",
    "coding.duplication/5",
    "coding.duplication/6",
    "coding.clean_code/1",
    "coding.log/1",
];
/// The only encoding accepted by this transport.
const ARTIFACT_ENCODING: &str = "gzip+json";
/// The largest source name accepted by this transport.
const MAX_SOURCE_NAME_BYTES: usize = 128;

/// The upload body a runner Pod sends for its complete report artifact.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobArtifactUpload {
    /// `duplication_report` or `clean_code_findings_<aspect>`.
    pub kind: String,
    /// Named source for a multi-source job; absent for a single-source job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Payload format (`coding.duplication/6`, or legacy `/2`–`/5`).
    pub format: String,
    /// `gzip+json`.
    pub encoding: String,
    /// SHA-256 hex of the uncompressed JSON payload.
    pub sha256: String,
    /// Standard base64 of the gzip-compressed JSON payload.
    pub data: String,
}

/// What the artifact upload stored.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobArtifactUploaded {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub format: String,
    pub sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// The body `POST /api/jobs/artifacts` sends: job id, kind and optional source name.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobArtifactRequest {
    pub id: String,
    /// `duplication_report` or `clean_code_findings_<aspect>`.
    pub kind: String,
    /// Named source for a multi-source job; absent for a single-source job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Store one complete report artifact uploaded with its per-job capability token.
///
/// # Errors
///
/// `AppError::NotFound` for a missing, wrong or expired token, `AppError::BadRequest` for an
/// invalid envelope, encoding, gzip stream, sha256 or payload, and `AppError::PayloadTooLarge`
/// when either transport cap is exceeded.
#[utoipa::path(
    post,
    path = "/api/jobs/artifacts/upload",
    tag = "jobs",
    request_body = JobArtifactUpload,
    responses(
        (status = 200, description = "Report artifact stored", body = JobArtifactUploaded),
        (status = 400, description = "Invalid artifact envelope or payload"),
        (status = 404, description = "Unknown or expired capability token"),
        (status = 413, description = "Artifact too large"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear token-check/validate/decompress/store flow.
pub async fn job_artifact_upload(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    payload: Result<Json<JobArtifactUpload>, JsonRejection>,
) -> Result<Json<JobArtifactUploaded>, AppError> {
    let token = headers
        .get("x-artifact-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if token.is_empty() {
        return Err(AppError::NotFound("job artifact token".to_owned()));
    }
    let Json(body) = payload.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge(rejection.body_text())
        } else {
            AppError::BadRequest(rejection.body_text())
        }
    })?;
    let Some((job_id, tenant_id)) = crate::store::job_artifact_token(&pool, token).await? else {
        return Err(AppError::NotFound("job artifact token".to_owned()));
    };
    if !KNOWN_ARTIFACT_KINDS.contains(&body.kind.as_str()) {
        return Err(AppError::BadRequest(format!(
            "unknown artifact kind {:?}",
            body.kind
        )));
    }
    if !KNOWN_ARTIFACT_FORMATS.contains(&body.format.as_str()) {
        return Err(AppError::BadRequest(format!(
            "unknown artifact format {:?}",
            body.format
        )));
    }
    if body.encoding != ARTIFACT_ENCODING {
        return Err(AppError::BadRequest(format!(
            "encoding must be {ARTIFACT_ENCODING}"
        )));
    }
    if body.sha256.len() != 64 || !body.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "sha256 must be 64 hex characters".to_owned(),
        ));
    }
    if let Some(source) = &body.source {
        validate_source_name(source)?;
    }
    let source_key = body.source.clone().unwrap_or_default();
    let max_compressed = crate::domain::MAX_JOB_ARTIFACT_COMPRESSED_BYTES;
    if body.data.len() > max_compressed.div_ceil(3) * 4 + 4 {
        return Err(AppError::PayloadTooLarge(format!(
            "artifact body encodes to more than the {max_compressed}-byte compressed cap"
        )));
    }
    let compressed = decode_base64(&body.data)
        .ok_or_else(|| AppError::BadRequest("data is not valid base64".to_owned()))?;
    if compressed.len() > max_compressed {
        return Err(AppError::PayloadTooLarge(format!(
            "compressed artifact is {} bytes, over the {max_compressed}-byte cap",
            compressed.len()
        )));
    }
    let max_uncompressed = crate::domain::MAX_JOB_ARTIFACT_UNCOMPRESSED_BYTES;
    let uncompressed = decompress_capped(&compressed, max_uncompressed)?;
    let computed = crate::workspace::sha256_hex(&uncompressed);
    if !computed.eq_ignore_ascii_case(&body.sha256) {
        return Err(AppError::BadRequest(
            "sha256 does not match the uncompressed payload".to_owned(),
        ));
    }
    let parsed: Value = serde_json::from_slice(&uncompressed)
        .map_err(|error| AppError::BadRequest(format!("payload is not valid JSON: {error}")))?;
    let Some(object) = parsed.as_object() else {
        return Err(AppError::BadRequest(
            "payload must be a JSON object".to_owned(),
        ));
    };
    if object.get("format").and_then(Value::as_str) != Some(body.format.as_str()) {
        return Err(AppError::BadRequest(
            "payload format does not match the envelope".to_owned(),
        ));
    }
    let bytes = i64::try_from(uncompressed.len()).map_err(|_| {
        AppError::BadRequest("uncompressed size does not fit in the store".to_owned())
    })?;
    let compressed_bytes = i64::try_from(compressed.len()).map_err(|_| {
        AppError::BadRequest("compressed size does not fit in the store".to_owned())
    })?;
    let artifact = crate::store::NewJobArtifact {
        kind: body.kind.clone(),
        source_key,
        format: body.format.clone(),
        encoding: body.encoding.clone(),
        sha256: computed.to_lowercase(),
        bytes,
        compressed_bytes,
        data: body.data,
    };
    crate::store::upsert_job_artifact(&pool, &job_id, &tenant_id, &artifact).await?;
    Ok(Json(JobArtifactUploaded {
        kind: body.kind,
        source: body.source,
        format: body.format,
        sha256: computed.to_lowercase(),
        compressed_bytes: u64::try_from(compressed.len()).unwrap_or(u64::MAX),
        uncompressed_bytes: u64::try_from(uncompressed.len()).unwrap_or(u64::MAX),
    }))
}

/// Fetch one stored complete report artifact as the exact uncompressed JSON bytes the runner
/// uploaded, so `sha256(response body)` equals the `artifact.sha256` in the job result.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid request, `AppError::NotFound` when the tenant does not
/// own the job or no artifact is stored, and `AppError::Unavailable` when the stored bytes fail
/// verification.
#[utoipa::path(
    post,
    path = "/api/jobs/artifacts",
    tag = "jobs",
    params(TenantHeader),
    request_body = JobArtifactRequest,
    responses(
        (status = 200, description = "Stored report artifact JSON", body = serde_json::Value),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Job or artifact not found for this tenant"),
        (status = 410, description = "The runner log expired and its content was deleted"),
        (status = 503, description = "Stored artifact failed verification"),
    )
)]
pub async fn job_artifact(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<JobArtifactRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let Json(req) = payload.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;
    if !KNOWN_ARTIFACT_KINDS.contains(&req.kind.as_str()) {
        return Err(AppError::BadRequest(format!(
            "unknown artifact kind {:?}",
            req.kind
        )));
    }
    if let Some(source) = &req.source {
        validate_source_name(source)?;
    }
    let source_key = req.source.clone().unwrap_or_default();
    let _ = crate::store::get_job(&state.pool, tenant.as_str(), &req.id).await?;
    let Some(stored) = crate::store::get_job_artifact(
        &state.pool,
        tenant.as_str(),
        &req.id,
        &req.kind,
        &source_key,
    )
    .await?
    else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "artifact_not_found",
            "no stored artifact for this job, kind and source",
        ));
    };
    if stored.data.is_empty() {
        return Err(AppError::coded(
            StatusCode::GONE,
            "artifact_expired",
            format!(
                "the {} of this job expired and its content was deleted; the job's result is kept",
                req.kind
            ),
        ));
    }
    if stored.encoding != ARTIFACT_ENCODING {
        return Err(AppError::Unavailable(
            "stored artifact has an unsupported encoding".to_owned(),
        ));
    }
    let compressed = decode_base64(&stored.data)
        .ok_or_else(|| AppError::Unavailable("stored artifact is not valid base64".to_owned()))?;
    let uncompressed = decompress_capped(
        &compressed,
        crate::domain::MAX_JOB_ARTIFACT_UNCOMPRESSED_BYTES,
    )
    .map_err(|_| AppError::Unavailable("stored artifact is not a valid gzip payload".to_owned()))?;
    if !crate::workspace::sha256_hex(&uncompressed).eq_ignore_ascii_case(&stored.sha256) {
        return Err(AppError::Unavailable(
            "stored artifact failed its sha256 check".to_owned(),
        ));
    }
    // Validate the stored JSON without re-serialising it: the response bytes must stay
    // byte-identical to the upload (and to the sha256 the job result reports).
    let _: Value = serde_json::from_slice(&uncompressed)
        .map_err(|_| AppError::Unavailable("stored artifact is not valid JSON".to_owned()))?;
    Ok(([(CONTENT_TYPE, "application/json")], uncompressed).into_response())
}

fn validate_source_name(source: &str) -> Result<(), AppError> {
    if source.is_empty()
        || source.len() > MAX_SOURCE_NAME_BYTES
        || source.chars().any(|c| c.is_ascii_control())
    {
        return Err(AppError::BadRequest(format!(
            "source must be 1..={MAX_SOURCE_NAME_BYTES} bytes with no control characters"
        )));
    }
    Ok(())
}

/// Standard base64 (padding optional) to bytes; `None` on any invalid character.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'=' {
            // Padding is only valid at the end (one or two '=').
            if bytes[index..].iter().any(|b| *b != b'=') {
                return None;
            }
            break;
        }
        let digit = value(byte)?;
        buffer = (buffer << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
        buffer &= (1u32 << bits) - 1;
    }
    Some(out)
}

/// Gzip-decompress `compressed`, refusing to buffer more than `max_bytes` uncompressed bytes.
fn decompress_capped(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, AppError> {
    let decoder = GzDecoder::new(compressed);
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    let mut reader = decoder.take(limit);
    reader
        .read_to_end(&mut out)
        .map_err(|error| AppError::BadRequest(format!("payload is not valid gzip: {error}")))?;
    if out.len() > max_bytes {
        return Err(AppError::PayloadTooLarge(format!(
            "uncompressed artifact exceeds the {max_bytes}-byte cap"
        )));
    }
    Ok(out)
}
