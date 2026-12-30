//! Session lifecycle: open/status/close/exec/services/sync/reap.
//!
//! Each operation validates input purely first, then touches Postgres and the session Pod through
//! [`super::kube::SessionKube`]. Teardown always deletes the Pod and verifies its absence; a
//! failed verification is recorded (`teardown_verified = false`) and retried by the reaper.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sqlx::PgPool;

use crate::AppState;
use crate::error::AppError;
use crate::routes::sessions::{
    CloseSessionResponse, ExecSessionRequest, ExecSessionResponse, OpenSessionRequest,
    ProbeServiceRequest, ProbeServiceResponse, ReapItem, ReapSessionsRequest, ReapSessionsResponse,
    ServiceListResponse, SessionView, StartServiceRequest, StartServiceResponse,
    StopServiceRequest, StopServiceResponse, SyncSessionRequest, SyncSessionResponse,
};
use crate::workspace_store;

use super::exec_plan;
use super::kube::{PodAbsence, PodPhase, SESSION_READY_TIMEOUT, SessionKube, SessionKubeError};
use super::model::{
    SessionRow, SessionService, TeardownReport, clamp_ttl, format_utc_timestamp,
    resolve_probe_target, validate_argv, validate_created_by, validate_exec_timeout, validate_port,
    validate_probe_path, validate_probe_timeout, validate_ready_timeout, validate_reap_limit,
    validate_service_id, validate_service_lifetime, validate_service_name, validate_session_id,
    validate_workdir,
};
use super::store;

/// Materialisation of a workspace into a new Pod is bounded by this timeout.
const MATERIALIZE_TIMEOUT_SECONDS: u64 = 120;
/// How often an in-flight open refreshes the row's `updated_at` heartbeat, so the reaper can
/// tell a live start (a cold runner-image pull can take minutes) from an abandoned one.
const OPEN_HEARTBEAT_SECONDS: u64 = 5;
/// How long a service launch script may take before it is reported failed.
const SERVICE_START_TIMEOUT_SECONDS: u64 = 15;
/// How long a service stop script may take (it waits up to 5 s before SIGKILL).
const SERVICE_STOP_TIMEOUT_SECONDS: u64 = 15;
/// Inner HTTP timeout for one readiness probe during service start.
const READINESS_PROBE_INNER_SECONDS: u32 = 2;
/// How long one readiness probe exec may take.
const READINESS_PROBE_TIMEOUT_SECONDS: u64 = 5;
/// Attempts to observe Pod absence after a delete request when the API has not marked the Pod
/// for deletion (a delete that did not take effect).
const VERIFY_ABSENT_ATTEMPTS: u8 = 5;
/// Delay between those checks.
const VERIFY_ABSENT_DELAY_MS: u64 = 200;
/// How long a Pod that carries a `deletionTimestamp` may take to disappear. The session manifest
/// sets `terminationGracePeriodSeconds: 10` and kata VM teardown adds a few seconds: measured
/// 2026-12-24, a live kata session Pod was gone ~15 s after the delete, while the old ~1 s check
/// reported every healthy close as `502 session_teardown_failed`. Bounded so `reap` cannot hang
/// on a stuck Pod.
const VERIFY_TERMINATING_WINDOW: Duration = Duration::from_secs(25);
/// Delay between absence checks while the Pod is terminating.
const VERIFY_TERMINATING_DELAY_MS: u64 = 500;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Map a Kubernetes/session-runtime error into the HTTP error envelope.
#[must_use]
pub fn kube_error(error: SessionKubeError) -> AppError {
    match error {
        SessionKubeError::Config(message) => AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "session_runtime_unavailable",
            format!("session sandbox runtime is unavailable: {message}"),
        ),
        SessionKubeError::NotFound(name) => AppError::coded(
            StatusCode::NOT_FOUND,
            "session_pod_not_found",
            format!("session pod {name:?} does not exist"),
        ),
        SessionKubeError::ForeignPod {
            name,
            expected,
            found,
        } => AppError::coded(
            StatusCode::CONFLICT,
            "session_pod_conflict",
            format!("pod {name:?} belongs to {found:?}, not session {expected:?}"),
        ),
        SessionKubeError::Manifest(message) => AppError::coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_runtime_error",
            message,
        ),
        SessionKubeError::Protocol(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "session_exec_failed",
            format!("exec protocol error: {message}"),
        ),
        SessionKubeError::Transport(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "session_kubernetes_error",
            format!("kubernetes API: {message}"),
        ),
        SessionKubeError::Api { status, body } => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "session_kubernetes_error",
            format!("kubernetes API returned {status}: {body}"),
        ),
    }
}

fn kube_from_env() -> Result<SessionKube, AppError> {
    SessionKube::from_env().map_err(kube_error)
}

fn parse_json_line<T: DeserializeOwned>(stdout: &str) -> Option<T> {
    stdout.lines().rev().find_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            None
        } else {
            serde_json::from_str::<T>(trimmed).ok()
        }
    })
}

#[derive(Debug, Deserialize)]
struct StartOutput {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    pid: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct StopOutput {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    stopped: bool,
    #[serde(default)]
    forced: bool,
}

#[derive(Debug, Deserialize)]
struct ProbeOutput {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    reachable: bool,
    #[serde(default)]
    pid_alive: Option<bool>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_truncated: bool,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    error: Option<String>,
}

/// Delete the Pod and verify its absence, bounded by a few retries. The returned report says
/// exactly what happened: whether a delete was accepted and whether a follow-up read proved the
/// Pod gone.
pub async fn teardown_pod(kube: &SessionKube, pod_name: &str) -> TeardownReport {
    let mut report = TeardownReport {
        deleted: false,
        verified_absent: false,
        pod_phase: "unknown".to_owned(),
        error: None,
    };
    match kube.phase(pod_name).await {
        Ok(PodPhase::Gone) => {
            report.verified_absent = true;
            "gone".clone_into(&mut report.pod_phase);
            return report;
        }
        Ok(phase) => phase.as_str().clone_into(&mut report.pod_phase),
        Err(error) => {
            report.error = Some(error.to_string());
            return report;
        }
    }
    match kube.delete_pod(pod_name).await {
        Ok(false) => {
            report.verified_absent = true;
            "gone".clone_into(&mut report.pod_phase);
            return report;
        }
        Ok(true) => report.deleted = true,
        Err(error) => {
            report.error = Some(error.to_string());
            return report;
        }
    }
    let terminating_deadline = Instant::now() + VERIFY_TERMINATING_WINDOW;
    let mut short_attempts = 0u8;
    loop {
        match kube.verify_absent(pod_name).await {
            Ok(PodAbsence::Gone) => {
                report.verified_absent = true;
                "gone".clone_into(&mut report.pod_phase);
                report.error = None;
                return report;
            }
            Ok(PodAbsence::Terminating) => {
                "terminating".clone_into(&mut report.pod_phase);
                report.error = None;
                if Instant::now() >= terminating_deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(VERIFY_TERMINATING_DELAY_MS)).await;
            }
            Ok(PodAbsence::Present) => {
                "terminating".clone_into(&mut report.pod_phase);
                report.error = None;
                short_attempts = short_attempts.saturating_add(1);
                if short_attempts >= VERIFY_ABSENT_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(VERIFY_ABSENT_DELAY_MS)).await;
            }
            Err(error) => {
                report.error = Some(error.to_string());
                short_attempts = short_attempts.saturating_add(1);
                if short_attempts >= VERIFY_ABSENT_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(VERIFY_ABSENT_DELAY_MS)).await;
            }
        }
    }
    if report.error.is_none() {
        report.error =
            Some("pod is still present after delete; teardown was not verified".to_owned());
    }
    report
}

fn mark_services_stopped(services: &[SessionService], now_epoch: i64) -> Vec<SessionService> {
    let ended = format_utc_timestamp(now_epoch);
    services
        .iter()
        .cloned()
        .map(|mut service| {
            if matches!(service.state.as_str(), "starting" | "running") {
                "stopped".clone_into(&mut service.state);
                service.ended_at = Some(ended.clone());
            }
            service
        })
        .collect()
}

fn build_view(
    row: &SessionRow,
    phase: PodPhase,
    pod_error: Option<String>,
    ttl_clamped: bool,
) -> Result<SessionView, AppError> {
    let logical_status = row.logical_status();
    Ok(SessionView {
        id: row.id.clone(),
        workspace_id: row.workspace_id.clone(),
        revision: row.revision,
        synced_revision: row.synced_revision,
        status: logical_status.to_owned(),
        expired: logical_status == "expired",
        remaining_ttl_seconds: row.remaining_ttl_seconds(),
        ttl_seconds: row.ttl_seconds_u32(),
        ttl_clamped,
        pod_name: row.pod_name.clone(),
        pod_namespace: row.pod_namespace.clone(),
        pod_phase: phase.as_str().to_owned(),
        pod_error,
        created_by: row.created_by.clone(),
        services: row.services_list()?,
        teardown: row.teardown_report()?,
        teardown_verified: row.teardown_verified,
        close_reason: row.close_reason.clone(),
        created_at: row.created_at.clone(),
        updated_at: row.updated_at.clone(),
        closed_at: row.closed_at.clone(),
    })
}

fn ensure_open(row: &SessionRow) -> Result<(), AppError> {
    match row.logical_status() {
        "open" => Ok(()),
        "expired" => Err(AppError::coded(
            StatusCode::GONE,
            "session_expired",
            format!("session {} has expired", row.id),
        )),
        "closed" => Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_closed",
            format!("session {} is closed", row.id),
        )),
        "opening" => Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_opening",
            format!("session {} is still opening", row.id),
        )),
        "failed" => Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_failed",
            format!("session {} has failed", row.id),
        )),
        other => Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_not_open",
            format!("session {} status is {other}", row.id),
        )),
    }
}

async fn require_running_pod(
    state: &AppState,
    tenant: &str,
    kube: &SessionKube,
    row: &SessionRow,
) -> Result<(), AppError> {
    let phase = kube.phase(&row.pod_name).await.map_err(kube_error)?;
    if phase == PodPhase::Running {
        return Ok(());
    }
    if phase == PodPhase::Gone {
        let report = TeardownReport {
            deleted: false,
            verified_absent: true,
            pod_phase: "gone".to_owned(),
            error: None,
        };
        let services = row
            .services_list()
            .map(|list| mark_services_stopped(&list, row.now_epoch));
        let services = services.ok();
        let _ = store::mark_failed(
            &state.pool,
            tenant,
            &row.id,
            "pod_missing",
            Some(&report),
            services.as_deref(),
        )
        .await;
    }
    Err(AppError::coded(
        StatusCode::CONFLICT,
        "session_not_running",
        format!("session pod is {}", phase.as_str()),
    )
    .with_details(json!({"pod_phase": phase.as_str()})))
}

/// Open a session: validate, ensure the workspace revision is pinned, create the session Pod,
/// and return immediately with the row in `opening` state. A background task waits for the Pod
/// to run, materialises the pinned workspace tree and marks the row `open` (or fails it and
/// tears the Pod down); callers poll [`status`] until it reads `open` or `failed`.
///
/// The wait is detached from the request because a cold pull of the runner image takes minutes
/// on a kata node (measured 3m37s on mf1, 2026-12-24) while HTTP callers have far shorter
/// budgets (Envoy route timeouts, Claude Code's MCP tool-call limit).
///
/// # Errors
///
/// Missing opt-in (`400`), invalid TTL/label (`400`), missing/foreign workspace (`404`),
/// revision pin mismatch (`409`), Kubernetes runtime unavailable (`503`), and Pod create
/// failures (`502`, with the failed row recorded for reaping).
#[allow(clippy::too_many_lines)] // reason: one sequential open protocol; order is the contract.
pub async fn open(
    state: &AppState,
    tenant: &str,
    req: &OpenSessionRequest,
) -> Result<SessionView, AppError> {
    if !req.opt_in {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_opt_in_required",
            "opening a session is opt-in: send opt_in: true".to_owned(),
        ));
    }
    let (ttl_seconds, ttl_clamped) = clamp_ttl(req.ttl_seconds)?;
    let created_by = validate_created_by(req.created_by.as_deref())?;

    workspace_store::ensure_ready(&state.pool, tenant, &req.workspace_id).await?;
    let (meta, tree) =
        workspace_store::load_snapshot(&state.pool, tenant, &req.workspace_id).await?;
    if let Some(pinned) = req.revision
        && pinned != meta.revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {} is at revision {}, not the expected {pinned}",
                req.workspace_id, meta.revision
            ),
        )
        .with_details(json!({"current_revision": meta.revision})));
    }
    let revision = meta.revision;

    let kube = kube_from_env()?;
    let (id,): (String,) = sqlx::query_as("SELECT gen_random_uuid()::text")
        .fetch_one(&state.pool)
        .await?;
    let pod_name = SessionKube::pod_name(&id);
    let row = store::create_opening(
        &state.pool,
        &id,
        tenant,
        &req.workspace_id,
        revision,
        &pod_name,
        kube.namespace(),
        ttl_seconds,
        created_by.as_deref(),
    )
    .await?;
    let manifest = kube
        .pod_manifest(
            &id,
            tenant,
            &req.workspace_id,
            revision,
            row.expires_at_epoch,
        )
        .map_err(kube_error)?;

    if let Err(error) = kube.create_pod(&id, &manifest).await {
        let report = TeardownReport {
            deleted: false,
            verified_absent: false,
            pod_phase: "unknown".to_owned(),
            error: Some(error.to_string()),
        };
        let _ = store::mark_failed(
            &state.pool,
            tenant,
            &id,
            "pod_create_failed",
            Some(&report),
            None,
        )
        .await;
        return Err(kube_error(error));
    }

    spawn_open_completion(
        state.pool.clone(),
        kube,
        tenant.to_owned(),
        id.clone(),
        pod_name.clone(),
        tree,
    );
    // The Pod was just created and its phase has not been observed; callers poll status.
    build_view(&row, PodPhase::Unknown, None, ttl_clamped)
}

/// Start the detached completion of an asynchronous open.
fn spawn_open_completion(
    pool: PgPool,
    kube: SessionKube,
    tenant: String,
    id: String,
    pod_name: String,
    tree: crate::workspace::Tree,
) {
    tokio::spawn(async move {
        if let Err(error) = complete_open(&pool, &kube, &tenant, &id, &pod_name, &tree).await {
            tracing::warn!(session = %id, error = %error, "session open completion failed");
        }
    });
}

/// Finish an asynchronous open: wait for the Pod to reach `Running`, materialise the pinned
/// workspace tree and mark the row `open`. While this runs a heartbeat refreshes the row's
/// `updated_at` so the reaper only treats a silent row as abandoned. Any failure tears the Pod
/// down and records the row failed — except when the session was already closed or expired
/// meanwhile, which [`store::mark_failed`] leaves untouched.
async fn complete_open(
    pool: &PgPool,
    kube: &SessionKube,
    tenant: &str,
    id: &str,
    pod_name: &str,
    tree: &crate::workspace::Tree,
) -> Result<(), AppError> {
    let heartbeat = {
        let pool = pool.clone();
        let tenant = tenant.to_owned();
        let id = id.to_owned();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(OPEN_HEARTBEAT_SECONDS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match store::touch_opening(&pool, &tenant, &id).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        tracing::warn!(session = %id, error = %error, "session open heartbeat failed");
                    }
                }
            }
        })
    };
    let outcome = finish_open(pool, kube, tenant, id, pod_name, tree).await;
    heartbeat.abort();
    match outcome {
        Ok(()) => Ok(()),
        Err((reason, error)) => {
            let report = teardown_pod(kube, pod_name).await;
            let _ = store::mark_failed(pool, tenant, id, reason, Some(&report), None).await;
            Err(*error)
        }
    }
}

/// The wait + materialise + mark-open sequence, tagged with the `close_reason` a failure is
/// recorded under.
async fn finish_open(
    pool: &PgPool,
    kube: &SessionKube,
    tenant: &str,
    id: &str,
    pod_name: &str,
    tree: &crate::workspace::Tree,
) -> Result<(), (&'static str, Box<AppError>)> {
    let phase = kube
        .wait_running(pod_name, SESSION_READY_TIMEOUT)
        .await
        .map_err(|error| ("pod_wait_failed", Box::new(kube_error(error))))?;
    if phase != PodPhase::Running {
        return Err((
            "pod_not_running",
            Box::new(AppError::coded(
                StatusCode::BAD_GATEWAY,
                "session_pod_failed",
                format!(
                    "session pod {pod_name} did not reach Running (phase {})",
                    phase.as_str()
                ),
            )),
        ));
    }
    if let Some(archive) = exec_plan::materialize_archive(tree)
        .map_err(|error| ("materialize_failed", Box::new(error)))?
    {
        materialize(kube, pod_name, &archive)
            .await
            .map_err(|error| ("materialize_failed", Box::new(error)))?;
    }
    store::mark_open(pool, tenant, id)
        .await
        .map(|_| ())
        .map_err(|error| ("open_record_failed", Box::new(error)))
}

async fn materialize(kube: &SessionKube, pod_name: &str, archive: &[u8]) -> Result<(), AppError> {
    let outcome = kube
        .exec(
            pod_name,
            &exec_plan::materialize_argv(),
            Some(archive),
            Duration::from_secs(MATERIALIZE_TIMEOUT_SECONDS),
        )
        .await
        .map_err(kube_error)?;
    if outcome.success {
        return Ok(());
    }
    let reason = outcome.reason.clone().unwrap_or_else(|| {
        outcome.exit_code.map_or_else(
            || "materialisation failed".to_owned(),
            |code| format!("materialisation exited {code}"),
        )
    });
    Err(AppError::coded(
        StatusCode::BAD_GATEWAY,
        "session_materialize_failed",
        format!("workspace materialisation failed in pod {pod_name}: {reason}"),
    )
    .with_details(json!({
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "exit_code": outcome.exit_code,
    })))
}

async fn expire_row(pool: &PgPool, row: SessionRow) -> Result<SessionRow, AppError> {
    let services = row.services_list()?;
    let report = match SessionKube::from_env() {
        Ok(kube) => teardown_pod(&kube, &row.pod_name).await,
        Err(error) => TeardownReport {
            deleted: false,
            verified_absent: false,
            pod_phase: "unknown".to_owned(),
            error: Some(error.to_string()),
        },
    };
    let stopped = report
        .verified_absent
        .then(|| mark_services_stopped(&services, row.now_epoch));
    store::record_teardown(
        pool,
        &row.tenant_id,
        &row.id,
        "expired",
        "expired",
        &report,
        stopped.as_deref(),
    )
    .await
}

/// Read session status and pod phase, lazily tearing down an expired session Pod.
///
/// # Errors
///
/// `session_not_found` (`404`), a malformed id (`400`), and database errors. Pod API failures are
/// reported as `pod_phase: "unknown"` with `pod_error`, never fabricated as running/gone.
pub async fn status(state: &AppState, tenant: &str, id: &str) -> Result<SessionView, AppError> {
    validate_session_id(id)?;
    let mut row = store::get(&state.pool, tenant, id).await?;
    if (row.is_expired() || row.status == "expired") && row.status != "closed" {
        if !(row.status == "expired" && row.teardown_verified) {
            row = expire_row(&state.pool, row).await?;
        }
        let phase = if row.teardown_verified {
            PodPhase::Gone
        } else {
            PodPhase::Unknown
        };
        let pod_error = row.teardown_report()?.and_then(|report| report.error);
        return build_view(&row, phase, pod_error, false);
    }
    match row.status.as_str() {
        "open" | "opening" => {
            let kube = match SessionKube::from_env() {
                Ok(kube) => kube,
                Err(error) => {
                    return build_view(&row, PodPhase::Unknown, Some(error.to_string()), false);
                }
            };
            match kube.phase(&row.pod_name).await {
                Ok(PodPhase::Running) => build_view(&row, PodPhase::Running, None, false),
                Ok(PodPhase::Pending) => build_view(&row, PodPhase::Pending, None, false),
                Ok(PodPhase::Unknown) => build_view(&row, PodPhase::Unknown, None, false),
                Ok(PodPhase::Gone) => {
                    if row.status == "opening" {
                        return build_view(
                            &row,
                            PodPhase::Gone,
                            Some("session pod disappeared while opening".to_owned()),
                            false,
                        );
                    }
                    let report = TeardownReport {
                        deleted: false,
                        verified_absent: true,
                        pod_phase: "gone".to_owned(),
                        error: None,
                    };
                    let services = mark_services_stopped(&row.services_list()?, row.now_epoch);
                    let failed = store::mark_failed(
                        &state.pool,
                        tenant,
                        &row.id,
                        "pod_missing",
                        Some(&report),
                        Some(&services),
                    )
                    .await?;
                    build_view(&failed, PodPhase::Gone, None, false)
                }
                Ok(phase @ (PodPhase::Failed | PodPhase::Succeeded)) => {
                    if row.status == "opening" {
                        return build_view(
                            &row,
                            phase,
                            Some(format!("session pod phase is {}", phase.as_str())),
                            false,
                        );
                    }
                    let reason = if phase == PodPhase::Failed {
                        "pod_failed"
                    } else {
                        "pod_exited"
                    };
                    let services = mark_services_stopped(&row.services_list()?, row.now_epoch);
                    let failed = store::mark_failed(
                        &state.pool,
                        tenant,
                        &row.id,
                        reason,
                        None,
                        Some(&services),
                    )
                    .await?;
                    build_view(&failed, phase, None, false)
                }
                Err(error) => build_view(&row, PodPhase::Unknown, Some(error.to_string()), false),
            }
        }
        _ => {
            let phase = if row.teardown_verified {
                PodPhase::Gone
            } else {
                PodPhase::Unknown
            };
            let pod_error = row.teardown_report()?.and_then(|report| report.error);
            build_view(&row, phase, pod_error, false)
        }
    }
}

/// Close a session: delete the Pod and verify its absence. A deletion that cannot be verified
/// is reported as `502 session_teardown_failed` with the report in `details`; the row is not
/// marked closed so a retry (or the reaper) can finish.
///
/// # Errors
///
/// `session_not_found` (`404`), `session_runtime_unavailable` (`503`), `session_teardown_failed`
/// (`502`) and database errors.
pub async fn close(
    state: &AppState,
    tenant: &str,
    id: &str,
) -> Result<CloseSessionResponse, AppError> {
    validate_session_id(id)?;
    let row = store::get(&state.pool, tenant, id).await?;
    if row.status == "closed"
        || (matches!(row.status.as_str(), "expired" | "failed") && row.teardown_verified)
    {
        let report = row.teardown_report()?.unwrap_or_default();
        return Ok(CloseSessionResponse {
            id: row.id.clone(),
            status: row.logical_status().to_owned(),
            closed: true,
            deleted: report.deleted,
            verified_absent: report.verified_absent,
            pod_name: row.pod_name.clone(),
            teardown: report,
        });
    }
    let kube = kube_from_env()?;
    let report = teardown_pod(&kube, &row.pod_name).await;
    if !report.verified_absent {
        let status = if row.is_expired() || row.status == "expired" {
            "expired"
        } else {
            row.status.as_str()
        };
        let reason = row.close_reason.as_deref().unwrap_or("close_failed");
        let _ = store::record_teardown(&state.pool, tenant, &row.id, status, reason, &report, None)
            .await;
        let details = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "session_teardown_failed",
            format!(
                "pod {} deletion could not be verified: {}",
                row.pod_name,
                report
                    .error
                    .clone()
                    .unwrap_or_else(|| "still present".to_owned())
            ),
        )
        .with_details(details));
    }
    let expired = row.is_expired() || row.status == "expired";
    let (status, close_reason) = if expired {
        ("expired", "expired".to_owned())
    } else if row.status == "failed" {
        (
            "failed",
            row.close_reason
                .clone()
                .unwrap_or_else(|| "failed".to_owned()),
        )
    } else {
        ("closed", "client".to_owned())
    };
    let services = mark_services_stopped(&row.services_list()?, row.now_epoch);
    let updated = store::record_teardown(
        &state.pool,
        tenant,
        &row.id,
        status,
        &close_reason,
        &report,
        Some(&services),
    )
    .await?;
    Ok(CloseSessionResponse {
        id: updated.id.clone(),
        status: updated.logical_status().to_owned(),
        closed: true,
        deleted: report.deleted,
        verified_absent: report.verified_absent,
        pod_name: updated.pod_name.clone(),
        teardown: report,
    })
}

/// Execute one bounded allowlisted argv inside a session Pod.
///
/// # Errors
///
/// `session_command_refused` / `session_cwd_invalid` / `session_timeout_invalid` (`400`),
/// `session_not_found` (`404`), `session_expired` (`410`), `session_not_running` (`409`) and
/// Kubernetes exec failures (`502`).
pub async fn exec(
    state: &AppState,
    tenant: &str,
    req: &ExecSessionRequest,
) -> Result<ExecSessionResponse, AppError> {
    validate_session_id(&req.id)?;
    validate_argv(&req.argv)?;
    let cwd = validate_workdir(req.cwd.as_deref())?;
    let timeout = validate_exec_timeout(req.timeout_seconds)?;
    let row = store::get(&state.pool, tenant, &req.id).await?;
    ensure_open(&row)?;
    let kube = kube_from_env()?;
    require_running_pod(state, tenant, &kube, &row).await?;
    let planned = exec_plan::build_exec_argv(&req.argv, cwd.as_deref());
    let outcome = kube
        .exec(
            &row.pod_name,
            &planned,
            None,
            Duration::from_secs(u64::from(timeout)),
        )
        .await
        .map_err(kube_error)?;
    Ok(ExecSessionResponse {
        session_id: row.id,
        argv: req.argv.clone(),
        cwd,
        exit_code: outcome.exit_code,
        success: outcome.success,
        timed_out: outcome.timed_out,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        stdout_truncated: outcome.stdout_truncated,
        stderr_truncated: outcome.stderr_truncated,
        reason: outcome.reason,
        duration_ms: outcome.duration_ms,
    })
}

/// Start a long-running allowlisted process in the session Pod, wait for its loopback HTTP
/// readiness probe, and record pid/port/state.
///
/// # Errors
///
/// Validation refusals (`400`/`409`), `session_not_found` (`404`), `session_expired` (`410`),
/// `session_not_running` (`409`), and Pod exec failures (`502`). A launched process that never
/// passes readiness is stopped and reported `ready: false` with a reason.
#[allow(clippy::too_many_lines)] // reason: validate -> launch -> bounded readiness loop -> record.
pub async fn start_service(
    state: &AppState,
    tenant: &str,
    req: &StartServiceRequest,
) -> Result<StartServiceResponse, AppError> {
    validate_session_id(&req.id)?;
    validate_argv(&req.argv)?;
    let port = validate_port(req.port)?;
    let workdir = validate_workdir(req.workdir.as_deref())?;
    let name = validate_service_name(req.name.as_deref())?;
    let readiness_path = validate_probe_path(req.readiness_path.as_deref())?;
    let ready_timeout = validate_ready_timeout(req.ready_timeout_seconds)?;
    let max_lifetime = validate_service_lifetime(req.max_lifetime_seconds)?;
    let row = store::get(&state.pool, tenant, &req.id).await?;
    ensure_open(&row)?;
    let services = row.services_list()?;
    exec_plan::validate_service_slot(&services, port)?;
    let service_id = exec_plan::next_service_id(&services);
    let kube = kube_from_env()?;
    require_running_pod(state, tenant, &kube, &row).await?;

    let start_argv = exec_plan::start_service_argv(&service_id, workdir.as_deref(), &req.argv);
    let started = kube
        .exec(
            &row.pod_name,
            &start_argv,
            None,
            Duration::from_secs(SERVICE_START_TIMEOUT_SECONDS),
        )
        .await
        .map_err(kube_error)?;
    let start_output: Option<StartOutput> = parse_json_line(&started.stdout);
    let Some(pid) = start_output
        .as_ref()
        .filter(|output| output.ok)
        .and_then(|output| output.pid)
        .filter(|pid| *pid > 0)
    else {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "session_service_start_failed",
            format!("service {service_id} could not be started"),
        )
        .with_details(json!({
            "stdout": started.stdout,
            "stderr": started.stderr,
            "exit_code": started.exit_code,
            "reason": started.reason,
        })));
    };
    let started_at = format_utc_timestamp(unix_now());
    let mut service = SessionService {
        id: service_id.clone(),
        name,
        argv: req.argv.clone(),
        port,
        workdir,
        state: "starting".to_owned(),
        pid: Some(pid),
        started_at: Some(started_at),
        ended_at: None,
        exit_code: None,
        max_lifetime_seconds: max_lifetime,
        failure_reason: None,
    };

    let mut ready = false;
    let mut failure_reason: Option<String> = None;
    let mut last_error: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(u64::from(ready_timeout));
    loop {
        let probe = exec_plan::probe_argv(
            port,
            &readiness_path,
            READINESS_PROBE_INNER_SECONDS,
            Some(pid),
        );
        match kube
            .exec(
                &row.pod_name,
                &probe,
                None,
                Duration::from_secs(READINESS_PROBE_TIMEOUT_SECONDS),
            )
            .await
        {
            Ok(outcome) => {
                if let Some(parsed) = parse_json_line::<ProbeOutput>(&outcome.stdout) {
                    if parsed.reachable {
                        ready = true;
                        break;
                    }
                    if parsed.pid_alive == Some(false) {
                        failure_reason = Some("process_exited".to_owned());
                        break;
                    }
                    last_error = parsed.error;
                } else {
                    last_error = Some(
                        outcome
                            .reason
                            .unwrap_or_else(|| "probe produced no parseable result".to_owned()),
                    );
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        if Instant::now() >= deadline {
            failure_reason = Some("ready_timeout".to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if ready {
        "running".clone_into(&mut service.state);
        if let Err(error) = store::append_service(&state.pool, tenant, &row.id, &service).await {
            let _ = kube
                .exec(
                    &row.pod_name,
                    &exec_plan::stop_service_argv(&service_id),
                    None,
                    Duration::from_secs(SERVICE_STOP_TIMEOUT_SECONDS),
                )
                .await;
            return Err(error);
        }
        return Ok(StartServiceResponse {
            session_id: row.id,
            service,
            ready: true,
            result: "ready".to_owned(),
            reason: None,
            url: Some(format!("http://127.0.0.1:{port}")),
        });
    }

    let _ = kube
        .exec(
            &row.pod_name,
            &exec_plan::stop_service_argv(&service_id),
            None,
            Duration::from_secs(SERVICE_STOP_TIMEOUT_SECONDS),
        )
        .await;
    let reason = match failure_reason {
        Some(reason) => match last_error {
            Some(error) if reason == "ready_timeout" => format!("{reason}: {error}"),
            _ => reason,
        },
        None => last_error.unwrap_or_else(|| "not_ready".to_owned()),
    };
    "failed".clone_into(&mut service.state);
    service.failure_reason = Some(reason.clone());
    service.ended_at = Some(format_utc_timestamp(unix_now()));
    store::append_service(&state.pool, tenant, &row.id, &service).await?;
    Ok(StartServiceResponse {
        session_id: row.id,
        service,
        ready: false,
        result: "failed".to_owned(),
        reason: Some(reason),
        url: None,
    })
}

/// List services registered in a session.
///
/// # Errors
///
/// `session_not_found` (`404`), a malformed id (`400`) and database errors.
pub async fn list_services(
    state: &AppState,
    tenant: &str,
    id: &str,
) -> Result<ServiceListResponse, AppError> {
    validate_session_id(id)?;
    let row = store::get(&state.pool, tenant, id).await?;
    let services = row.services_list()?;
    Ok(ServiceListResponse {
        session_id: row.id,
        services,
    })
}

/// Stop a service's process group and record its stopped state.
///
/// # Errors
///
/// `session_service_not_found` (`404`), `session_not_found` (`404`), `session_expired` (`410`),
/// `session_not_running` (`409`), and stop-script/exec failures (`502`).
pub async fn stop_service(
    state: &AppState,
    tenant: &str,
    req: &StopServiceRequest,
) -> Result<StopServiceResponse, AppError> {
    validate_session_id(&req.id)?;
    validate_service_id(&req.service_id)?;
    let row = store::get(&state.pool, tenant, &req.id).await?;
    let services = row.services_list()?;
    let Some(existing) = services
        .iter()
        .find(|service| service.id == req.service_id)
        .cloned()
    else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "session_service_not_found",
            format!(
                "service {} is not registered in this session",
                req.service_id
            ),
        ));
    };
    if matches!(existing.state.as_str(), "stopped" | "exited") {
        return Ok(StopServiceResponse {
            session_id: row.id,
            service: existing,
            stopped: true,
            forced: false,
        });
    }
    ensure_open(&row)?;
    let kube = kube_from_env()?;
    require_running_pod(state, tenant, &kube, &row).await?;
    let outcome = kube
        .exec(
            &row.pod_name,
            &exec_plan::stop_service_argv(&req.service_id),
            None,
            Duration::from_secs(SERVICE_STOP_TIMEOUT_SECONDS),
        )
        .await
        .map_err(kube_error)?;
    let parsed: Option<StopOutput> = parse_json_line(&outcome.stdout);
    let stopped = outcome.success
        && parsed
            .as_ref()
            .is_some_and(|output| output.ok && output.stopped);
    if !stopped {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "session_service_stop_failed",
            format!("service {} could not be stopped", req.service_id),
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
            "reason": outcome.reason,
        })));
    }
    let forced = parsed.as_ref().is_some_and(|output| output.forced);
    let mut updated = existing;
    "stopped".clone_into(&mut updated.state);
    updated.ended_at = Some(format_utc_timestamp(unix_now()));
    updated.failure_reason = None;
    store::replace_service(&state.pool, tenant, &row.id, &updated).await?;
    Ok(StopServiceResponse {
        session_id: row.id,
        service: updated,
        stopped: true,
        forced,
    })
}

/// Probe one loopback HTTP port inside the session Pod.
///
/// # Errors
///
/// Validation refusals (`400`), `session_service_not_found` (`404`), `session_not_found`
/// (`404`), `session_expired` (`410`), `session_not_running` (`409`) and probe/exec failures
/// (`502`).
pub async fn probe_service(
    state: &AppState,
    tenant: &str,
    req: &ProbeServiceRequest,
) -> Result<ProbeServiceResponse, AppError> {
    validate_session_id(&req.id)?;
    let path = validate_probe_path(req.path.as_deref())?;
    let timeout = validate_probe_timeout(req.timeout_seconds)?;
    let row = store::get(&state.pool, tenant, &req.id).await?;
    ensure_open(&row)?;
    let services = row.services_list()?;
    let port = resolve_probe_target(&services, req.service_id.as_deref(), req.port)?;
    let kube = kube_from_env()?;
    require_running_pod(state, tenant, &kube, &row).await?;
    let planned = exec_plan::probe_argv(port, &path, timeout, None);
    let outcome = kube
        .exec(
            &row.pod_name,
            &planned,
            None,
            Duration::from_secs(u64::from(timeout) + 5),
        )
        .await
        .map_err(kube_error)?;
    let Some(parsed) = parse_json_line::<ProbeOutput>(&outcome.stdout) else {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "session_probe_failed",
            format!("probe for port {port} produced no parseable result"),
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
            "reason": outcome.reason,
        })));
    };
    let error = if parsed.reachable {
        None
    } else {
        parsed.error.or_else(|| {
            outcome
                .reason
                .clone()
                .or_else(|| Some("unreachable".to_owned()))
        })
    };
    Ok(ProbeServiceResponse {
        session_id: row.id,
        port,
        path,
        reachable: parsed.reachable,
        status: parsed.status,
        body: parsed.body,
        body_truncated: parsed.body_truncated,
        duration_ms: if parsed.duration_ms > 0 {
            parsed.duration_ms
        } else {
            outcome.duration_ms
        },
        error: if parsed.ok {
            error
        } else {
            Some("probe failed".to_owned())
        },
    })
}

/// Sync explicit edits back into the workspace as a new revision, pinned to the session's last
/// synced revision unless `expected_revision` is supplied. A moved workspace answers
/// `revision_conflict`; nothing is overwritten silently.
///
/// # Errors
///
/// `session_not_found` (`404`), `session_expired` (`410`), workspace edit refusals (`400`,
/// `409`, `413`), `workspace_not_found` (`404`) and database errors.
pub async fn sync(
    state: &AppState,
    tenant: &str,
    req: &SyncSessionRequest,
) -> Result<SyncSessionResponse, AppError> {
    validate_session_id(&req.id)?;
    let row = store::get(&state.pool, tenant, &req.id).await?;
    ensure_open(&row)?;
    let expected = req.expected_revision.unwrap_or(row.synced_revision);
    let (revision, results) = workspace_store::apply(
        &state.pool,
        tenant,
        &row.workspace_id,
        Some(expected),
        &req.changes,
    )
    .await?;
    let updated = store::update_synced_revision(&state.pool, tenant, &row.id, revision).await?;
    let changed = revision != expected;
    let changed_files: Vec<String> = results.iter().map(|result| result.path.clone()).collect();
    Ok(SyncSessionResponse {
        session_id: updated.id,
        workspace_id: row.workspace_id,
        expected_revision: expected,
        revision,
        changed,
        changed_files,
        results,
    })
}

async fn process_reap_rows(
    pool: &PgPool,
    kube: &SessionKube,
    rows: Vec<SessionRow>,
) -> Result<ReapSessionsResponse, AppError> {
    let mut items = Vec::with_capacity(rows.len());
    let mut verified = 0u32;
    let mut failed = 0u32;
    for row in rows {
        let report = teardown_pod(kube, &row.pod_name).await;
        let expired = row.is_expired() || row.status == "expired";
        let (status, close_reason) = if report.verified_absent {
            if expired {
                ("expired", "expired".to_owned())
            } else if row.status == "opening" {
                ("failed", "opening_timeout".to_owned())
            } else if row.status == "failed" {
                (
                    "failed",
                    row.close_reason
                        .clone()
                        .unwrap_or_else(|| "failed".to_owned()),
                )
            } else {
                ("closed", "reaped".to_owned())
            }
        } else if expired {
            ("expired", "expired".to_owned())
        } else {
            (
                row.status.as_str(),
                row.close_reason
                    .clone()
                    .unwrap_or_else(|| "reap_failed".to_owned()),
            )
        };
        let services = if report.verified_absent {
            Some(mark_services_stopped(&row.services_list()?, row.now_epoch))
        } else {
            None
        };
        let updated = store::record_teardown(
            pool,
            &row.tenant_id,
            &row.id,
            status,
            &close_reason,
            &report,
            services.as_deref(),
        )
        .await?;
        if report.verified_absent {
            verified = verified.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        items.push(ReapItem {
            id: row.id.clone(),
            workspace_id: row.workspace_id.clone(),
            previous_status: row.logical_status().to_owned(),
            status: updated.logical_status().to_owned(),
            deleted: report.deleted,
            verified_absent: report.verified_absent,
            error: report.error,
        });
    }
    Ok(ReapSessionsResponse {
        reaped: u32::try_from(items.len()).unwrap_or(u32::MAX),
        verified_absent: verified,
        failed,
        sessions: items,
    })
}

/// Reap expired sessions for one tenant.
///
/// # Errors
///
/// `session_reap_limit_invalid` (`400`), `session_runtime_unavailable` (`503`) when work exists
/// and the Kubernetes runtime is not configured, and database errors.
pub async fn reap(
    state: &AppState,
    tenant: &str,
    req: &ReapSessionsRequest,
) -> Result<ReapSessionsResponse, AppError> {
    let limit = validate_reap_limit(req.limit)?;
    let rows = store::due_for_reap(&state.pool, Some(tenant), limit).await?;
    if rows.is_empty() {
        return Ok(ReapSessionsResponse {
            reaped: 0,
            verified_absent: 0,
            failed: 0,
            sessions: Vec::new(),
        });
    }
    let kube = kube_from_env()?;
    process_reap_rows(&state.pool, &kube, rows).await
}

/// Reap due sessions across every tenant. This is the hook a worker loop would call with its
/// configured [`SessionKube`]; the HTTP route is tenant-scoped.
///
/// # Errors
///
/// `AppError::Database` on a query/update failure.
pub async fn reap_all(
    pool: &PgPool,
    kube: &SessionKube,
    limit: u32,
) -> Result<ReapSessionsResponse, AppError> {
    let rows = store::due_for_reap(pool, None, limit).await?;
    process_reap_rows(pool, kube, rows).await
}
