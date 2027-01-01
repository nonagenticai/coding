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
//!
//! `CODING_ADMITTED_TENANTS` bounds which resolved tenant ids are admitted: unset admits every
//! valid tenant (and logs that once at startup); set to a valid comma-separated list admits only
//! those ids; present but blank, empty, unreadable (non-UTF-8) or malformed admits nobody.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::error::AppError;

/// Header name (HTTP header names are case-insensitive; this is the canonical spelling).
pub const TENANT_HEADER: &str = "X-Tenant-Id";
/// Environment variable carrying the comma-separated admitted tenant ids.
pub const ADMITTED_TENANTS_ENV: &str = "CODING_ADMITTED_TENANTS";
/// Upper bound on the header value; tenant ids are UUIDs or short slugs.
const MAX_LEN: usize = 128;

/// Whether `value` is a valid tenant id: 1..=128 bytes of ASCII alphanumeric, `-` or `_`.
///
/// The same grammar applies to request headers and to every token of `CODING_ADMITTED_TENANTS`,
/// so slugs (`conveyor`, `default`) and UUIDs are both valid.
#[must_use]
fn valid_tenant_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Tenant admission policy read from `CODING_ADMITTED_TENANTS`.
///
/// * `Unrestricted`: the variable is absent; every valid tenant id is admitted (the
///   pre-allowlist behaviour), and the service logs this once at startup.
/// * `Explicit`: the variable is set to a valid comma-separated list; only those ids are
///   admitted.
/// * `DenyAll`: the variable is present but empty, blank, non-UTF-8 (unreadable), or contains an
///   empty or invalid token; nobody is admitted. A malformed value never falls back to
///   allow-all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AdmittedTenants {
    /// No list configured: admit every valid tenant.
    #[default]
    Unrestricted,
    /// Only the listed tenant ids are admitted.
    Explicit(Arc<HashSet<String>>),
    /// The variable is set but empty, unreadable or malformed: admit nobody.
    DenyAll,
}

impl AdmittedTenants {
    /// Parse a raw `CODING_ADMITTED_TENANTS` value. `None` means the variable is absent.
    ///
    /// A present value is comma-separated; each token is trimmed and must be a valid tenant id.
    /// A blank value, an empty token (e.g. a trailing comma) or any invalid token yields
    /// [`AdmittedTenants::DenyAll`], never `Unrestricted`.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::Unrestricted;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::DenyAll;
        }
        let mut ids = HashSet::new();
        for token in trimmed.split(',') {
            let token = token.trim();
            if !valid_tenant_id(token) {
                return Self::DenyAll;
            }
            ids.insert(token.to_owned());
        }
        Self::Explicit(Arc::new(ids))
    }

    /// Whether a resolved tenant id is admitted by this policy.
    #[must_use]
    pub fn admits(&self, tenant: &str) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Explicit(ids) => ids.contains(tenant),
            Self::DenyAll => false,
        }
    }

    /// The one clear startup log line describing the configured admission policy.
    #[must_use]
    pub fn startup_notice(&self) -> &'static str {
        match self {
            Self::Unrestricted => {
                "CODING_ADMITTED_TENANTS is not set: no admitted-tenant list is configured; \
                 every valid tenant is admitted"
            }
            Self::Explicit(_) => {
                "CODING_ADMITTED_TENANTS is set: only the listed tenants are admitted"
            }
            Self::DenyAll => {
                "CODING_ADMITTED_TENANTS is set but empty, unreadable or malformed: \
                 every tenant is refused"
            }
        }
    }

    /// Log the startup notice once (the caller invokes this once from `serve`).
    pub fn log_startup(&self) {
        match self {
            Self::Unrestricted => tracing::info!("{}", self.startup_notice()),
            Self::Explicit(ids) => tracing::info!(
                admitted_tenant_count = ids.len(),
                "{}",
                self.startup_notice()
            ),
            Self::DenyAll => tracing::warn!("{}", self.startup_notice()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantId(pub String);

impl TenantId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Extract the tenant from the trusted edge header (or the configured default tenant when
    /// the header is absent) and refuse it unless the admission policy admits it.
    ///
    /// The admission check runs on the resolved tenant, so a missing header is checked through
    /// the default tenant exactly like an explicit header.
    ///
    /// # Errors
    ///
    /// `AppError::Unauthorized` when `X-Tenant-Id` is absent and no default tenant is configured,
    /// or when its value is not a valid tenant id. `AppError::Coded` with status 403
    /// (`tenant_not_admitted`) when the resolved tenant is not in the admitted-tenant list.
    pub(crate) fn from_headers(
        headers: &axum::http::HeaderMap,
        default_tenant: Option<&str>,
        admitted: &AdmittedTenants,
    ) -> Result<Self, AppError> {
        let tenant = if let Some(raw) = headers.get(TENANT_HEADER) {
            let value = raw
                .to_str()
                .map_err(|_| AppError::Unauthorized(format!("invalid {TENANT_HEADER} header")))?
                .trim();
            if !valid_tenant_id(value) {
                return Err(AppError::Unauthorized(format!(
                    "invalid {TENANT_HEADER} header"
                )));
            }
            TenantId(value.to_owned())
        } else {
            // Fail-closed unless a deployment deliberately names a default tenant for callers
            // that sit inside the cluster with no trusted edge (conveyor).
            match default_tenant {
                Some(default) => {
                    tracing::debug!(tenant = default, "using CODING_DEFAULT_TENANT");
                    TenantId(default.to_owned())
                }
                None => {
                    return Err(AppError::Unauthorized(format!(
                        "missing {TENANT_HEADER} header"
                    )));
                }
            }
        };
        if !admitted.admits(tenant.as_str()) {
            return Err(AppError::coded(
                StatusCode::FORBIDDEN,
                "tenant_not_admitted",
                format!("tenant {} is not admitted", tenant.as_str()),
            ));
        }
        Ok(tenant)
    }

    /// The extraction itself: pure header inspection, so no future is needed.
    fn from_parts(parts: &Parts, state: &crate::AppState) -> Result<Self, AppError> {
        Self::from_headers(
            &parts.headers,
            state.default_tenant.as_deref(),
            &state.admitted_tenants,
        )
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

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    use super::*;

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn headers_with(value: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(TENANT_HEADER, HeaderValue::from_str(value).expect("header"));
        }
        headers
    }

    fn assert_forbidden(result: Result<TenantId, AppError>) {
        let error = result.expect_err("expected 403 tenant_not_admitted");
        assert!(
            matches!(
                &error,
                AppError::Coded { status, code, .. }
                    if *status == StatusCode::FORBIDDEN && *code == "tenant_not_admitted"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn unset_list_allows_every_tenant_and_logs_the_startup_notice() {
        let policy = AdmittedTenants::parse(None);
        assert_eq!(policy, AdmittedTenants::Unrestricted);
        assert!(policy.admits("tenant-a"));
        assert!(policy.admits("8ab28c8e-6fe6-49e4-905a-164c122e9640"));

        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || CaptureWriter(sink.clone()))
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || policy.log_startup());
        let logged = String::from_utf8(captured.lock().expect("capture lock").clone())
            .expect("captured log is utf8");
        assert!(logged.contains("CODING_ADMITTED_TENANTS"), "{logged}");
        assert!(
            logged
                .to_lowercase()
                .contains("no admitted-tenant list is configured"),
            "{logged}"
        );
    }

    #[test]
    fn explicit_list_admits_only_listed_tenants() {
        let policy = AdmittedTenants::parse(Some(" tenant-a , tenant-b "));
        assert!(policy.admits("tenant-a"));
        assert!(policy.admits("tenant-b"));
        assert!(!policy.admits("tenant-c"));
        assert!(!policy.admits(""));
    }

    #[test]
    fn empty_blank_and_malformed_values_deny_all() {
        let long = "a".repeat(MAX_LEN + 1);
        for raw in [
            "",
            "   ",
            ",",
            "a,",
            ",a",
            "a,,b",
            "a b",
            "../x",
            long.as_str(),
        ] {
            let policy = AdmittedTenants::parse(Some(raw));
            assert_eq!(policy, AdmittedTenants::DenyAll, "{raw:?}");
            assert!(!policy.admits("a"), "{raw:?}");
            assert!(!policy.admits("tenant-a"), "{raw:?}");
            assert!(!policy.admits(""), "{raw:?}");
        }
    }

    #[test]
    fn from_headers_admits_a_listed_tenant_or_listed_default() {
        let policy = AdmittedTenants::parse(Some("tenant-a,tenant-b"));
        let by_header = TenantId::from_headers(&headers_with(Some("tenant-a")), None, &policy)
            .expect("listed header tenant is admitted");
        assert_eq!(by_header.as_str(), "tenant-a");
        let by_default = TenantId::from_headers(&headers_with(None), Some("tenant-b"), &policy)
            .expect("listed default tenant is admitted");
        assert_eq!(by_default.as_str(), "tenant-b");
    }

    #[test]
    fn from_headers_refuses_an_unlisted_tenant_or_default_with_403() {
        let policy = AdmittedTenants::parse(Some("tenant-a"));
        assert_forbidden(TenantId::from_headers(
            &headers_with(Some("tenant-b")),
            None,
            &policy,
        ));
        assert_forbidden(TenantId::from_headers(
            &headers_with(None),
            Some("tenant-c"),
            &policy,
        ));
        for denied in [
            AdmittedTenants::parse(Some("")),
            AdmittedTenants::parse(Some("  ")),
            AdmittedTenants::parse(Some("tenant-a,")),
            AdmittedTenants::DenyAll,
        ] {
            assert_forbidden(TenantId::from_headers(
                &headers_with(Some("tenant-a")),
                None,
                &denied,
            ));
            assert_forbidden(TenantId::from_headers(
                &headers_with(None),
                Some("tenant-a"),
                &denied,
            ));
        }
    }

    #[test]
    fn unrestricted_policy_keeps_missing_and_invalid_header_behaviour() {
        let policy = AdmittedTenants::Unrestricted;
        let header = TenantId::from_headers(&headers_with(Some("any-tenant")), None, &policy)
            .expect("unrestricted admits any valid header");
        assert_eq!(header.as_str(), "any-tenant");
        let default = TenantId::from_headers(&headers_with(None), Some("fallback"), &policy)
            .expect("unrestricted admits the configured default");
        assert_eq!(default.as_str(), "fallback");
        assert!(matches!(
            TenantId::from_headers(&headers_with(None), None, &policy),
            Err(AppError::Unauthorized(_))
        ));
        assert!(matches!(
            TenantId::from_headers(&headers_with(Some("../x")), None, &policy),
            Err(AppError::Unauthorized(_))
        ));
    }
}
