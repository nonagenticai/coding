//! Session constants, durable row model and pure validation/state helpers.
//!
//! Nothing here touches Kubernetes or Postgres: TTL clamping, allowlist validation, port/path
//! rules and the logical status/expiry transition are unit-testable without either.

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::AppError;

/// Default session TTL when the request omits it: 15 minutes.
pub const DEFAULT_SESSION_TTL_SECONDS: u32 = 900;
/// Smallest session TTL a request may ask for.
pub const MIN_SESSION_TTL_SECONDS: u32 = 30;
/// Largest session TTL; a larger request is clamped to this value and reported as clamped.
pub const MAX_SESSION_TTL_SECONDS: u32 = 3600;
/// Default seconds a user command may run inside a session.
pub const DEFAULT_EXEC_TIMEOUT_SECONDS: u32 = 60;
/// Largest seconds a user command may run inside a session.
pub const MAX_EXEC_TIMEOUT_SECONDS: u32 = 300;
/// Captured stdout cap carried in an exec response (matches the runner command kind).
pub const MAX_EXEC_STDOUT_BYTES: usize = 32 * 1024;
/// Captured stderr cap carried in an exec response.
pub const MAX_EXEC_STDERR_BYTES: usize = 16 * 1024;
/// Most services one session may hold.
pub const MAX_SESSION_SERVICES: usize = 8;
/// Default readiness timeout for a started service.
pub const DEFAULT_READY_TIMEOUT_SECONDS: u32 = 30;
/// Largest readiness timeout for a started service.
pub const MAX_READY_TIMEOUT_SECONDS: u32 = 120;
/// Default service lifetime ceiling (one hour, bounded by the session TTL).
pub const DEFAULT_SERVICE_MAX_LIFETIME_SECONDS: u32 = 3600;
/// Largest service lifetime ceiling a request may set (four hours).
pub const MAX_SERVICE_MAX_LIFETIME_SECONDS: u32 = 14_400;
/// Largest `created_by` label carried on a session.
pub const MAX_CREATED_BY_BYTES: usize = 128;
/// Largest service label.
pub const MAX_SERVICE_NAME_BYTES: usize = 64;
/// Largest probe path.
pub const MAX_PROBE_PATH_BYTES: usize = 512;
/// Largest probe response body returned.
pub const PROBE_BODY_CAP_BYTES: usize = 8 * 1024;
/// Default probe timeout.
pub const DEFAULT_PROBE_TIMEOUT_SECONDS: u32 = 10;
/// Largest probe timeout.
pub const MAX_PROBE_TIMEOUT_SECONDS: u32 = 60;
/// An `opening` row whose heartbeat (`updated_at`) is older than this many seconds is an
/// abandoned start and is reaped as failed. A live open refreshes the heartbeat every few
/// seconds while it waits for the Pod (a cold runner-image pull can take minutes).
pub const OPENING_STALE_SECONDS: i64 = 120;
/// Most expired sessions one reap call processes.
pub const DEFAULT_REAP_LIMIT: u32 = 50;
/// Largest reap batch.
pub const MAX_REAP_LIMIT: u32 = 100;

/// One long-running process started inside a session Pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SessionService {
    /// Stable per-session service id (`svc-1`, ...).
    pub id: String,
    /// Optional caller label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Validated allowlisted argv executed without a shell.
    pub argv: Vec<String>,
    /// Loopback port the service is expected to listen on (1024..=65535, never 8000).
    pub port: u16,
    /// Relative work directory inside the workspace; omitted means the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// `starting`, `running`, `exited`, `stopped` or `failed`.
    pub state: String,
    /// Process id inside the session Pod when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    /// RFC 3339 UTC start time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// RFC 3339 UTC end time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Exit code when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Safety lifetime ceiling recorded for this service.
    pub max_lifetime_seconds: u32,
    /// Why the service failed or was not ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// The last Pod deletion/verification result recorded for a session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TeardownReport {
    /// Whether a delete request was accepted (or the Pod was already absent).
    pub deleted: bool,
    /// Whether a follow-up read proved the Pod is gone.
    pub verified_absent: bool,
    /// Pod phase observed during teardown (`running`, `gone`, `unknown`, ...).
    pub pod_phase: String,
    /// Transport/API error when teardown failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One `workspace_sessions` row as stored.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionRow {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub revision: i64,
    pub synced_revision: i64,
    pub status: String,
    pub pod_name: String,
    pub pod_namespace: String,
    pub ttl_seconds: i32,
    pub expires_at: String,
    pub expires_at_epoch: i64,
    pub now_epoch: i64,
    pub created_by: Option<String>,
    pub services: serde_json::Value,
    pub teardown: Option<serde_json::Value>,
    pub teardown_verified: bool,
    pub close_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub closed_at: Option<String>,
}

impl SessionRow {
    /// The stored status with expiry applied: an `open` row past `expires_at` reads `expired`.
    /// An `opening` row does not expire — its TTL clock starts when the session becomes open,
    /// and an abandoned start is bounded by the heartbeat-stale reaper instead.
    #[must_use]
    pub fn logical_status(&self) -> &str {
        if self.status == "expired"
            || (self.status == "open" && self.now_epoch >= self.expires_at_epoch)
        {
            "expired"
        } else {
            self.status.as_str()
        }
    }

    /// Whether the row is open and past its expiry clock.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.status == "open" && self.now_epoch >= self.expires_at_epoch
    }

    /// Remaining TTL in seconds (0 once expired or closed; a full TTL while still opening,
    /// because the clock starts when the session becomes open).
    #[must_use]
    pub fn remaining_ttl_seconds(&self) -> i64 {
        if self.status == "closed" || self.status == "expired" || self.is_expired() {
            0
        } else if self.status == "opening" {
            i64::from(self.ttl_seconds_u32())
        } else {
            self.expires_at_epoch.saturating_sub(self.now_epoch).max(0)
        }
    }

    /// Whether the session may accept exec/service calls right now.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.logical_status() == "open"
    }

    /// Effective TTL as `u32` (stored integer is positive by constraint).
    #[must_use]
    pub fn ttl_seconds_u32(&self) -> u32 {
        u32::try_from(self.ttl_seconds).unwrap_or(0)
    }

    /// Decode the stored `services` jsonb array.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored jsonb does not match the service shape.
    pub fn services_list(&self) -> Result<Vec<SessionService>, AppError> {
        serde_json::from_value(self.services.clone()).map_err(|error| {
            AppError::Unavailable(format!("session {} services are corrupt: {error}", self.id))
        })
    }

    /// Decode the stored `teardown` jsonb object, when present.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored jsonb does not match the teardown shape.
    pub fn teardown_report(&self) -> Result<Option<TeardownReport>, AppError> {
        self.teardown
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| {
                AppError::Unavailable(format!("session {} teardown is corrupt: {error}", self.id))
            })
    }
}

/// Clamp/validate a requested session TTL. `Some(true)` means the request asked for longer than
/// [`MAX_SESSION_TTL_SECONDS`] and was clamped.
///
/// # Errors
///
/// `session_ttl_invalid` (400) when `ttl_seconds` is 0 or below [`MIN_SESSION_TTL_SECONDS`].
pub fn clamp_ttl(requested: Option<u32>) -> Result<(u32, bool), AppError> {
    let Some(ttl) = requested else {
        return Ok((DEFAULT_SESSION_TTL_SECONDS, false));
    };
    if ttl == 0 || ttl < MIN_SESSION_TTL_SECONDS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_ttl_invalid",
            format!(
                "ttl_seconds must be between {MIN_SESSION_TTL_SECONDS} and \
                 {MAX_SESSION_TTL_SECONDS}"
            ),
        ));
    }
    if ttl > MAX_SESSION_TTL_SECONDS {
        return Ok((MAX_SESSION_TTL_SECONDS, true));
    }
    Ok((ttl, false))
}

/// Validate an optional `created_by` label.
///
/// # Errors
///
/// `session_invalid` (400) when the label is over [`MAX_CREATED_BY_BYTES`] or contains control
/// characters.
pub fn validate_created_by(created_by: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = created_by else {
        return Ok(None);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > MAX_CREATED_BY_BYTES
        || !value.chars().all(|ch| !ch.is_control() && ch != '\u{7f}')
    {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_invalid",
            format!(
                "created_by must be at most {MAX_CREATED_BY_BYTES} bytes with no control \
                 characters"
            ),
        ));
    }
    Ok(Some(value.to_owned()))
}

/// Validate a canonical session UUID.
///
/// # Errors
///
/// `AppError::BadRequest` when `id` is not a canonical hyphenated UUID.
pub fn validate_session_id(id: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(id, "session id")
        .map_err(|error| AppError::BadRequest(error.message))
}

/// Validate a session exec/service argv against the compiled-in command allowlist and bounds.
///
/// # Errors
///
/// `session_command_refused` (400) naming the refused program, option or bound.
pub fn validate_argv(argv: &[String]) -> Result<(), AppError> {
    crate::runner::command::validate_argv(argv).map_err(|message| {
        AppError::coded(StatusCode::BAD_REQUEST, "session_command_refused", message)
    })
}

/// Validate an optional relative work directory (`None`, empty or `.` mean the workspace root).
/// Returns the normalized relative path, or `None` for the root.
///
/// # Errors
///
/// `session_cwd_invalid` (400) when the path is absolute, escapes the tree or is malformed.
pub fn validate_workdir(cwd: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = cwd.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw == "." {
        return Ok(None);
    }
    crate::runner::command::validate_cwd(raw).map_err(|message| {
        AppError::coded(StatusCode::BAD_REQUEST, "session_cwd_invalid", message)
    })?;
    Ok(Some(raw.to_owned()))
}

/// Validate an exec timeout (default [`DEFAULT_EXEC_TIMEOUT_SECONDS`], max
/// [`MAX_EXEC_TIMEOUT_SECONDS`]).
///
/// # Errors
///
/// `session_timeout_invalid` (400) when the timeout is 0 or over the cap.
pub fn validate_exec_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_EXEC_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_EXEC_TIMEOUT_SECONDS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_timeout_invalid",
            format!("timeout_seconds must be between 1 and {MAX_EXEC_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

/// Validate a service port: 1024..=65535, never 8000 (the owner port reservation).
///
/// # Errors
///
/// `session_port_invalid` (400) or `session_port_forbidden` (400).
pub fn validate_port(port: u16) -> Result<u16, AppError> {
    if port < 1024 {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_port_invalid",
            format!("port {port} is privileged; use a port in 1024..=65535"),
        ));
    }
    if port == 8000 {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_port_forbidden",
            "port 8000 is reserved and may never be used".to_owned(),
        ));
    }
    Ok(port)
}

/// Validate a service id (`[A-Za-z0-9._-]{1,64}`).
///
/// # Errors
///
/// `session_service_id_invalid` (400).
pub fn validate_service_id(id: &str) -> Result<(), AppError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_service_id_invalid",
            format!("service id {id:?} must be 1..=64 characters of [A-Za-z0-9._-]"),
        ))
    }
}

/// Validate an optional service name label.
///
/// # Errors
///
/// `session_service_name_invalid` (400).
pub fn validate_service_name(name: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = name.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let valid = raw.len() <= MAX_SERVICE_NAME_BYTES
        && raw
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if valid {
        Ok(Some(raw.to_owned()))
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_service_name_invalid",
            format!(
                "service name must be 1..={MAX_SERVICE_NAME_BYTES} characters of [A-Za-z0-9._-]"
            ),
        ))
    }
}

/// Validate a service readiness timeout (default [`DEFAULT_READY_TIMEOUT_SECONDS`], max
/// [`MAX_READY_TIMEOUT_SECONDS`]).
///
/// # Errors
///
/// `session_timeout_invalid` (400).
pub fn validate_ready_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_READY_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_READY_TIMEOUT_SECONDS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_timeout_invalid",
            format!("ready_timeout_seconds must be between 1 and {MAX_READY_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

/// Validate a service lifetime ceiling (default [`DEFAULT_SERVICE_MAX_LIFETIME_SECONDS`], max
/// [`MAX_SERVICE_MAX_LIFETIME_SECONDS`]).
///
/// # Errors
///
/// `session_timeout_invalid` (400).
pub fn validate_service_lifetime(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_SERVICE_MAX_LIFETIME_SECONDS);
    };
    if seconds == 0 || seconds > MAX_SERVICE_MAX_LIFETIME_SECONDS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_timeout_invalid",
            format!(
                "max_lifetime_seconds must be between 1 and {MAX_SERVICE_MAX_LIFETIME_SECONDS}"
            ),
        ));
    }
    Ok(seconds)
}

/// Validate a probe path (default `/`): starts with `/`, at most [`MAX_PROBE_PATH_BYTES`],
/// printable ASCII without whitespace or control characters.
///
/// # Errors
///
/// `session_probe_path_invalid` (400).
pub fn validate_probe_path(path: Option<&str>) -> Result<String, AppError> {
    let value = path.unwrap_or("/").trim();
    if value.is_empty() {
        return Ok("/".to_owned());
    }
    let valid = value.starts_with('/')
        && value.len() <= MAX_PROBE_PATH_BYTES
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        && !value.contains('\\');
    if valid {
        Ok(value.to_owned())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_probe_path_invalid",
            format!(
                "path must start with '/' and be 1..={MAX_PROBE_PATH_BYTES} printable ASCII \
                 bytes without whitespace or backslash"
            ),
        ))
    }
}

/// Validate a probe timeout (default [`DEFAULT_PROBE_TIMEOUT_SECONDS`], max
/// [`MAX_PROBE_TIMEOUT_SECONDS`]).
///
/// # Errors
///
/// `session_timeout_invalid` (400).
pub fn validate_probe_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_PROBE_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_PROBE_TIMEOUT_SECONDS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_timeout_invalid",
            format!("timeout_seconds must be between 1 and {MAX_PROBE_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

/// Validate a reap limit (default [`DEFAULT_REAP_LIMIT`], max [`MAX_REAP_LIMIT`]).
///
/// # Errors
///
/// `session_reap_limit_invalid` (400).
pub fn validate_reap_limit(limit: Option<u32>) -> Result<u32, AppError> {
    let Some(value) = limit else {
        return Ok(DEFAULT_REAP_LIMIT);
    };
    if value == 0 || value > MAX_REAP_LIMIT {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_reap_limit_invalid",
            format!("limit must be between 1 and {MAX_REAP_LIMIT}"),
        ));
    }
    Ok(value)
}

/// Format a Unix-seconds timestamp as an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_utc_timestamp(epoch_seconds: i64) -> String {
    let days = epoch_seconds.div_euclid(86_400);
    let seconds = epoch_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// Validate a probe target: either a service id or a loopback port, or both agreeing.
///
/// # Errors
///
/// `AppError::BadRequest` (400) when neither is supplied, when both disagree, or when the port is
/// out of range.
pub fn resolve_probe_target(
    services: &[SessionService],
    service_id: Option<&str>,
    port: Option<u16>,
) -> Result<u16, AppError> {
    let from_service = match service_id {
        Some(id) => {
            validate_service_id(id)?;
            let Some(service) = services.iter().find(|service| service.id == id) else {
                return Err(AppError::coded(
                    StatusCode::NOT_FOUND,
                    "session_service_not_found",
                    format!("service {id} is not registered in this session"),
                ));
            };
            Some(service.port)
        }
        None => None,
    };
    let port = match (from_service, port) {
        (Some(service_port), Some(requested)) if service_port != requested => {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "session_probe_target_invalid",
                format!(
                    "service port {service_port} does not match the requested port {requested}"
                ),
            ));
        }
        (Some(service_port), _) => service_port,
        (None, Some(requested)) => validate_port(requested)?,
        (None, None) => {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "session_probe_target_invalid",
                "supply service_id or port to probe".to_owned(),
            ));
        }
    };
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: &str, expires_at: i64, now: i64) -> SessionRow {
        SessionRow {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            tenant_id: "t".to_owned(),
            workspace_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            revision: 1,
            synced_revision: 1,
            status: status.to_owned(),
            pod_name: "coding-session-x".to_owned(),
            pod_namespace: "coding-runs".to_owned(),
            ttl_seconds: 900,
            expires_at: "2026-12-17T00:00:00Z".to_owned(),
            expires_at_epoch: expires_at,
            now_epoch: now,
            created_by: None,
            services: serde_json::json!([]),
            teardown: None,
            teardown_verified: false,
            close_reason: None,
            created_at: "2026-12-17T00:00:00Z".to_owned(),
            updated_at: "2026-12-17T00:00:00Z".to_owned(),
            closed_at: None,
        }
    }

    #[test]
    fn utc_timestamps_format_epochs() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn ttl_is_defaulted_bounded_and_clamped() {
        assert_eq!(
            clamp_ttl(None).unwrap(),
            (DEFAULT_SESSION_TTL_SECONDS, false)
        );
        assert_eq!(clamp_ttl(Some(60)).unwrap(), (60, false));
        assert_eq!(
            clamp_ttl(Some(999_999)).unwrap(),
            (MAX_SESSION_TTL_SECONDS, true)
        );
        assert!(clamp_ttl(Some(0)).is_err());
        assert!(clamp_ttl(Some(29)).is_err());
    }

    #[test]
    fn logical_status_reports_expiry_and_remaining_ttl() {
        let open = row("open", 1_100, 1_000);
        assert_eq!(open.logical_status(), "open");
        assert_eq!(open.remaining_ttl_seconds(), 100);
        assert!(open.is_active());

        let expired = row("open", 900, 1_000);
        assert_eq!(expired.logical_status(), "expired");
        assert!(expired.is_expired());
        assert!(!expired.is_active());
        assert_eq!(expired.remaining_ttl_seconds(), 0);

        let closed = row("closed", 2_000, 1_000);
        assert_eq!(closed.logical_status(), "closed");
        assert_eq!(closed.remaining_ttl_seconds(), 0);
    }

    #[test]
    fn an_opening_row_does_not_expire_and_reports_the_full_ttl() {
        // TTL starts when the session becomes open: a slow cold-pull open must not expire
        // before the Pod is ready, and the remaining TTL is the full requested TTL.
        let opening = row("opening", 900, 1_000);
        assert_eq!(opening.logical_status(), "opening");
        assert!(!opening.is_expired());
        assert!(!opening.is_active());
        assert_eq!(opening.remaining_ttl_seconds(), 900);
    }

    #[test]
    fn port_rules_and_service_validation() {
        assert!(validate_port(1024).is_ok());
        assert!(validate_port(65535).is_ok());
        assert!(validate_port(1023).is_err());
        assert!(validate_port(8000).is_err());
        assert!(validate_service_id("svc-1").is_ok());
        assert!(validate_service_id("bad/id").is_err());
        assert!(validate_service_name(Some("api")).unwrap().is_some());
        assert!(validate_service_name(Some("bad name")).is_err());
        assert_eq!(validate_probe_path(None).unwrap(), "/");
        assert_eq!(validate_probe_path(Some("/health")).unwrap(), "/health");
        assert!(validate_probe_path(Some("health")).is_err());
        assert!(validate_probe_path(Some("/a b")).is_err());
    }

    #[test]
    fn exec_argv_uses_the_runner_allowlist_and_rejects_shells() {
        assert!(validate_argv(&["cargo".to_owned(), "test".to_owned()]).is_ok());
        assert!(validate_argv(&["sh".to_owned(), "-c".to_owned(), "id".to_owned()]).is_err());
        assert!(validate_argv(&["python3".to_owned(), "-c".to_owned(), "1".to_owned()]).is_err());
        assert!(validate_argv(&[]).is_err());
        assert!(validate_workdir(Some("../escape")).is_err());
        assert_eq!(validate_workdir(Some(".")).unwrap(), None);
        assert_eq!(
            validate_workdir(Some("sources/a")).unwrap().as_deref(),
            Some("sources/a")
        );
    }

    #[test]
    fn probe_target_resolves_service_port_or_explicit_port() {
        let services = vec![SessionService {
            id: "svc-1".to_owned(),
            name: None,
            argv: vec!["node".to_owned(), "server.js".to_owned()],
            port: 18080,
            workdir: None,
            state: "running".to_owned(),
            pid: Some(42),
            started_at: None,
            ended_at: None,
            exit_code: None,
            max_lifetime_seconds: 3600,
            failure_reason: None,
        }];
        assert_eq!(
            resolve_probe_target(&services, Some("svc-1"), None).unwrap(),
            18080
        );
        assert_eq!(
            resolve_probe_target(&services, None, Some(18081)).unwrap(),
            18081
        );
        assert!(resolve_probe_target(&services, Some("svc-1"), Some(9)).is_err());
        assert!(resolve_probe_target(&services, Some("svc-2"), None).is_err());
        assert!(resolve_probe_target(&services, None, None).is_err());
    }
}
