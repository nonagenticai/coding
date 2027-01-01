//! GitHub App webhook intake. Owned by the git/GitHub wave.
//!
//! `POST /api/webhooks/github` reads the raw body itself (bounded), verifies the GitHub
//! `X-Hub-Signature-256` HMAC-SHA256 over the exact bytes with a constant-time compare, and stores
//! the delivery idempotently by `(tenant_id, delivery_id)`. A duplicate delivery answers success
//! without re-processing. `POST /api/webhooks/list` surfaces stored events tenant-scoped.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

/// Environment variable carrying the webhook signing secret.
pub const WEBHOOK_SECRET_ENV: &str = "CODING_GITHUB_WEBHOOK_SECRET";
/// Largest raw webhook body accepted.
pub const MAX_WEBHOOK_BYTES: usize = 1024 * 1024;
/// Default page size for the stored-events list.
const DEFAULT_LIST_LIMIT: u32 = 20;
/// Largest page size for the stored-events list.
const MAX_LIST_LIMIT: u32 = 100;
/// How long the raw webhook body may take to arrive.
const WEBHOOK_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Tenant stored for deliveries that carry no tenant edge header and no default tenant.
const FALLBACK_TENANT: &str = "github-webhook";

/// `POST /api/webhooks/list` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookListRequest {
    /// Maximum events to return; default 20, at most 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only return events with this GitHub event name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// Return deliveries with a delivery id strictly less than this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_delivery_id: Option<String>,
}

fn bad(code: &'static str, message: impl Into<String>) -> AppError {
    AppError::coded(StatusCode::BAD_REQUEST, code, message)
}

fn header_token<'a>(
    headers: &'a HeaderMap,
    name: &str,
    code: &'static str,
) -> Result<&'a str, AppError> {
    let Some(value) = headers.get(name) else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            code,
            format!("missing {name} header"),
        ));
    };
    let Ok(text) = value.to_str() else {
        return Err(bad(code, format!("{name} must be printable ASCII")));
    };
    let valid = !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(bad(
            code,
            format!("{name} must be 1..=128 characters of [A-Za-z0-9._-]"),
        ));
    }
    Ok(text)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    for pair in bytes.as_chunks::<2>().0 {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

/// Verify a GitHub `X-Hub-Signature-256` header against the raw body with a constant-time HMAC
/// comparison.
///
/// # Errors
///
/// `403 webhook_signature_invalid` when the header is malformed or does not match the HMAC.
pub fn verify_signature(secret: &str, body: &[u8], signature_header: &str) -> Result<(), AppError> {
    let Some(hex) = signature_header.strip_prefix("sha256=") else {
        return Err(AppError::coded(
            StatusCode::FORBIDDEN,
            "webhook_signature_invalid",
            "X-Hub-Signature-256 must use the sha256=<hex> form",
        ));
    };
    let Some(provided) = decode_hex(hex) else {
        return Err(AppError::coded(
            StatusCode::FORBIDDEN,
            "webhook_signature_invalid",
            "X-Hub-Signature-256 must carry 64 hexadecimal characters",
        ));
    };
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = aws_lc_rs::hmac::sign(&key, body);
    aws_lc_rs::constant_time::verify_slices_are_equal(tag.as_ref(), &provided).map_err(|_| {
        AppError::coded(
            StatusCode::FORBIDDEN,
            "webhook_signature_invalid",
            "the webhook HMAC-SHA256 signature does not match the raw body",
        )
    })
}

fn webhook_secret() -> Result<String, AppError> {
    std::env::var(WEBHOOK_SECRET_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook_not_configured",
                format!("{WEBHOOK_SECRET_ENV} is not configured; webhook intake is fail-closed"),
            )
        })
}

fn valid_tenant(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn webhook_tenant(headers: &HeaderMap, default_tenant: Option<&str>) -> String {
    if let Some(value) = headers
        .get("x-tenant-id")
        .and_then(|raw| raw.to_str().ok())
        .map(str::trim)
        .filter(|value| valid_tenant(value))
    {
        return value.to_owned();
    }
    if let Some(default) = default_tenant
        .map(str::trim)
        .filter(|value| valid_tenant(value))
    {
        return default.to_owned();
    }
    FALLBACK_TENANT.to_owned()
}

/// Receive one GitHub App webhook delivery.
///
/// The raw body is bounded to [`MAX_WEBHOOK_BYTES`], the HMAC-SHA256 signature is verified before
/// parsing, and the event is inserted idempotently by delivery id. A duplicate returns success
/// with `duplicate: true` and is not processed again.
///
/// # Errors
///
/// `400 webhook_invalid_header` / `webhook_invalid_payload`, `401 webhook_signature_missing`,
/// `403 webhook_signature_invalid`, `413` for an oversized body, `503 webhook_not_configured`,
/// and a database error.
#[utoipa::path(
    post,
    path = "/api/webhooks/github",
    tag = "webhooks",
    params(
        ("X-GitHub-Event" = String, Header, description = "GitHub event name"),
        ("X-GitHub-Delivery" = String, Header, description = "Unique delivery id"),
        ("X-Hub-Signature-256" = String, Header, description = "HMAC-SHA256 of the raw body"),
    ),
    request_body(content = String, content_type = "application/json",
                 description = "Raw GitHub webhook JSON payload"),
    responses(
        (status = 200, description = "Duplicate delivery accepted without reprocessing", body = serde_json::Value),
        (status = 202, description = "New delivery stored", body = serde_json::Value),
        (status = 400, description = "Missing/malformed event headers or payload"),
        (status = 401, description = "Missing X-Hub-Signature-256 header"),
        (status = 403, description = "Invalid HMAC-SHA256 signature"),
        (status = 413, description = "Payload over the webhook cap"),
        (status = 503, description = "Webhook secret not configured"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: linear header/body/signature/persist flow reads clearer in one handler
pub async fn github_webhook(
    State(state): State<AppState>,
    request: Request,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let headers = request.headers().clone();
    let event = header_token(&headers, "x-github-event", "webhook_invalid_header")?.to_owned();
    let delivery_id =
        header_token(&headers, "x-github-delivery", "webhook_invalid_header")?.to_owned();
    let Some(signature_value) = headers.get("x-hub-signature-256") else {
        return Err(AppError::coded(
            StatusCode::UNAUTHORIZED,
            "webhook_signature_missing",
            "missing X-Hub-Signature-256 header",
        ));
    };
    let signature = signature_value.to_str().map_err(|_| {
        AppError::coded(
            StatusCode::FORBIDDEN,
            "webhook_signature_invalid",
            "X-Hub-Signature-256 must be printable ASCII",
        )
    })?;
    let secret = webhook_secret()?;
    let limit = MAX_WEBHOOK_BYTES;
    let read = tokio::time::timeout(
        WEBHOOK_READ_TIMEOUT,
        axum::body::to_bytes(request.into_body(), limit + 1),
    )
    .await;
    let Ok(read) = read else {
        return Err(AppError::RequestTimeout(
            "the webhook payload did not arrive in time".to_owned(),
        ));
    };
    let Ok(body) = read else {
        return Err(AppError::PayloadTooLarge(format!(
            "the webhook payload could not be read in full, or is over the {limit}-byte cap"
        )));
    };
    if body.len() > limit {
        return Err(AppError::PayloadTooLarge(format!(
            "the webhook payload is {} bytes, over the {limit}-byte cap",
            body.len()
        )));
    }
    verify_signature(&secret, &body, signature)?;
    let payload: Value = serde_json::from_slice::<Value>(&body).map_err(|error| {
        bad(
            "webhook_invalid_payload",
            format!("invalid JSON payload: {error}"),
        )
    })?;
    let Some(object) = payload.as_object() else {
        return Err(bad(
            "webhook_invalid_payload",
            "the webhook payload must be a JSON object",
        ));
    };
    let action = object
        .get("action")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        .map(str::to_owned);
    let tenant = webhook_tenant(&headers, state.default_tenant.as_deref());
    if !state.admitted_tenants.admits(&tenant) {
        return Err(AppError::coded(
            StatusCode::FORBIDDEN,
            "tenant_not_admitted",
            format!("tenant {tenant} is not admitted"),
        ));
    }
    let payload_bytes = i64::try_from(body.len()).unwrap_or(i64::MAX);
    let inserted = sqlx::query(
        r"
        INSERT INTO github_webhook_events
            (tenant_id, delivery_id, event, action, payload, payload_bytes)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (tenant_id, delivery_id) DO NOTHING
        ",
    )
    .bind(&tenant)
    .bind(&delivery_id)
    .bind(&event)
    .bind(action.as_deref())
    .bind(&payload)
    .bind(payload_bytes)
    .execute(&state.pool)
    .await?;
    let duplicate = inserted.rows_affected() == 0;
    let status = if duplicate {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((
        status,
        Json(json!({
            "delivery_id": delivery_id,
            "event": event,
            "tenant_id": tenant,
            "duplicate": duplicate,
            "stored": !duplicate,
            "payload_bytes": payload_bytes,
        })),
    ))
}

#[derive(Debug, sqlx::FromRow)]
struct WebhookEventRow {
    delivery_id: String,
    event: String,
    action: Option<String>,
    payload: Value,
    payload_bytes: i64,
    received_at: String,
}

/// List stored GitHub webhook deliveries for the tenant, newest delivery id first.
///
/// # Errors
///
/// `400 webhook_invalid_list` for bad limits or filters, `401` without tenant, database errors.
#[utoipa::path(
    post,
    path = "/api/webhooks/list",
    tag = "webhooks",
    params(TenantHeader),
    request_body = WebhookListRequest,
    responses(
        (status = 200, description = "Stored webhook events", body = serde_json::Value),
        (status = 400, description = "Invalid limit or filter"),
        (status = 401, description = "Missing or invalid tenant"),
    )
)]
pub async fn webhook_list(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<WebhookListRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = match payload {
        Ok(Json(req)) => req,
        Err(rejection) => return Err(bad("webhook_invalid_list", rejection.body_text())),
    };
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(bad(
            "webhook_invalid_list",
            format!("limit must be 1..={MAX_LIST_LIMIT}"),
        ));
    }
    if let Some(event) = req.event.as_deref() {
        let valid = !event.is_empty()
            && event.len() <= 128
            && event
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if !valid {
            return Err(bad(
                "webhook_invalid_list",
                "event filter must be 1..=128 characters of [A-Za-z0-9._-]",
            ));
        }
    }
    if let Some(cursor) = req.after_delivery_id.as_deref() {
        let valid = !cursor.is_empty()
            && cursor.len() <= 128
            && cursor
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if !valid {
            return Err(bad(
                "webhook_invalid_list",
                "after_delivery_id must be 1..=128 characters of [A-Za-z0-9._-]",
            ));
        }
    }
    let fetch_limit = i64::from(limit) + 1;
    let rows: Vec<WebhookEventRow> = sqlx::query_as(
        r#"
        SELECT delivery_id,
               event,
               action,
               payload,
               payload_bytes,
               to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS received_at
        FROM github_webhook_events
        WHERE tenant_id = $1
          AND ($3::text IS NULL OR delivery_id < $3)
          AND ($4::text IS NULL OR event = $4)
        ORDER BY delivery_id DESC
        LIMIT $2
        "#,
    )
    .bind(tenant.as_str())
    .bind(fetch_limit)
    .bind(req.after_delivery_id.as_deref())
    .bind(req.event.as_deref())
    .fetch_all(&state.pool)
    .await?;
    let has_more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut next: Option<String> = None;
    let mut events = Vec::new();
    for row in rows.into_iter().take(take) {
        if has_more {
            next = Some(row.delivery_id.clone());
        }
        events.push(json!({
            "delivery_id": row.delivery_id,
            "event": row.event,
            "action": row.action,
            "payload": row.payload,
            "payload_bytes": row.payload_bytes,
            "received_at": row.received_at,
        }));
    }
    Ok(Json(json!({
        "events": events,
        "max": limit,
        "next": next,
    })))
}

/// Webhook routes.
#[must_use]
pub fn router() -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::routes;
    utoipa_axum::router::OpenApiRouter::new()
        .routes(routes!(github_webhook))
        .routes(routes!(webhook_list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_verification_matches_computed_hmac_fixtures() {
        // openssl dgst -sha256 -hmac 'secret' over the bytes `hello`
        let fixture = "88aab3ede8d3adf94d26ab90d3bafd4a2083070c3bcce9c014ee04a443847c0b";
        assert!(verify_signature("secret", b"hello", &format!("sha256={fixture}")).is_ok());
        assert!(
            verify_signature(
                "secret",
                b"hello",
                &format!("sha256={}", fixture.to_uppercase())
            )
            .is_ok(),
            "hex is case-insensitive"
        );
        let other = "37124f55fe8c69be1cfddd6b42402a3bcc21db7def04262d8a293b4cc3d2e730";
        assert!(
            verify_signature(
                "coding-webhook-secret",
                br#"{"zen":"keep it logically awesome"}"#,
                &format!("sha256={other}")
            )
            .is_ok()
        );
    }

    #[test]
    fn signature_verification_rejects_wrong_malformed_and_missing_forms() {
        let fixture = "88aab3ede8d3adf94d26ab90d3bafd4a2083070c3bcce9c014ee04a443847c0b";
        for header in [
            format!("sha256={}", "0".repeat(64)),
            "deadbeef".to_owned(),
            format!("sha1={fixture}"),
            "sha256=not-hex".to_owned(),
            format!("sha256={fixture}00"),
        ] {
            let error = verify_signature("secret", b"hello", &header)
                .expect_err("invalid signature must be refused");
            assert!(
                matches!(
                    error,
                    AppError::Coded {
                        status: StatusCode::FORBIDDEN,
                        code: "webhook_signature_invalid",
                        ..
                    }
                ),
                "{header}"
            );
        }
        // A changed body with the original signature is refused.
        assert!(verify_signature("secret", b"hello!", &format!("sha256={fixture}")).is_err());
    }

    #[test]
    fn header_tokens_are_bounded_and_restricted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-github-event",
            "pull_request".parse().expect("valid header"),
        );
        assert_eq!(
            header_token(&headers, "x-github-event", "webhook_invalid_header").expect("token"),
            "pull_request"
        );
        headers.insert("x-github-event", "bad value".parse().expect("valid header"));
        assert!(header_token(&headers, "x-github-event", "webhook_invalid_header").is_err());
        headers.remove("x-github-event");
        assert!(header_token(&headers, "x-github-event", "webhook_invalid_header").is_err());
    }

    #[test]
    fn tenant_resolution_prefers_valid_header_then_default_then_fallback() {
        let mut headers = HeaderMap::new();
        assert_eq!(webhook_tenant(&headers, None), FALLBACK_TENANT);
        assert_eq!(webhook_tenant(&headers, Some("default-t")), "default-t");
        headers.insert("x-tenant-id", "edge-tenant".parse().expect("valid header"));
        assert_eq!(webhook_tenant(&headers, Some("default-t")), "edge-tenant");
        headers.insert("x-tenant-id", "bad tenant!".parse().expect("valid header"));
        assert_eq!(webhook_tenant(&headers, Some("default-t")), "default-t");
    }
}
