//! Trusted-header tenant extractor.
//!
//! The tenant arrives in `X-Tenant-Id`, set by the trusted edge in front of this service
//! (gateway / licence introspection), exactly like the Python services' `X-Tenant-*`
//! headers. The service TRUSTS it, so it must only be reachable through that edge
//! (mesh `AuthorizationPolicy` at onboarding). Never derive a tenant from a licence
//! `subject_id`.
//!
//! Use it as a handler argument: `async fn list(tenant: TenantId, ...)`, and document the
//! header in `OpenAPI` with `params(TenantHeader)` on the `#[utoipa::path]`.

use std::future::Future;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::error::AppError;

/// Header name (HTTP header names are case-insensitive; this is the canonical spelling).
pub const TENANT_HEADER: &str = "X-Tenant-Id";
/// Upper bound on the header value; tenant ids are UUIDs or short slugs.
const MAX_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantId(pub String);

impl TenantId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Extract the tenant from the trusted edge header (or the configured default tenant when
    /// the header is absent).
    ///
    /// # Errors
    ///
    /// `AppError::Unauthorized` when `X-Tenant-Id` is absent and no default tenant is configured,
    /// or when its value is not a valid tenant id.
    pub(crate) fn from_headers(
        headers: &axum::http::HeaderMap,
        default_tenant: Option<&str>,
    ) -> Result<Self, AppError> {
        let Some(raw) = headers.get(TENANT_HEADER) else {
            // Fail-closed unless a deployment deliberately names a default tenant for callers
            // that sit inside the cluster with no trusted edge (conveyor).
            return match default_tenant {
                Some(default) => {
                    tracing::debug!(tenant = default, "using CODING_DEFAULT_TENANT");
                    Ok(TenantId(default.to_owned()))
                }
                None => Err(AppError::Unauthorized(format!(
                    "missing {TENANT_HEADER} header"
                ))),
            };
        };
        let value = raw
            .to_str()
            .map_err(|_| AppError::Unauthorized(format!("invalid {TENANT_HEADER} header")))?
            .trim();
        let valid = !value.is_empty()
            && value.len() <= MAX_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(AppError::Unauthorized(format!(
                "invalid {TENANT_HEADER} header"
            )));
        }
        Ok(TenantId(value.to_owned()))
    }

    /// The extraction itself: pure header inspection, so no future is needed.
    fn from_parts(parts: &Parts, state: &crate::AppState) -> Result<Self, AppError> {
        Self::from_headers(&parts.headers, state.default_tenant.as_deref())
    }
}

impl FromRequestParts<crate::AppState> for TenantId {
    type Rejection = AppError;

    // reason: the extractor does no I/O, so the future is ready immediately.
    fn from_request_parts(
        parts: &mut Parts,
        state: &crate::AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Self::from_parts(parts, state))
    }
}

/// OpenAPI-only description of the header, for `params(TenantHeader)`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Header)]
pub struct TenantHeader {
    /// Tenant id set by the trusted edge.
    #[serde(rename = "X-Tenant-Id")]
    pub x_tenant_id: String,
}
