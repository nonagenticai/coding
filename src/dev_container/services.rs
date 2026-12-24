//! Dev-container loopback services (U11 P3): built-in PostgreSQL 19 throwaway and Redis,
//! custom services from the resolved spec, logs and loopback probes.
//!
//! Services are loopback-only: every custom service on a declared port is checked through the
//! fixed listener script and a service bound beyond `127.0.0.1`/`::1` is reported `not_loopback`
//! and stopped. Ports are 1024..=65535 and never 8000. Built-in DSNs are exported to the
//! commanding child only and are never persisted or revealed by listing/status calls.

#![allow(clippy::similar_names)] // reason: wire field names (name/port/pid/url) follow the API contract.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::json;

use crate::AppState;
use crate::dev_env::{DevEnvSpec, ServiceDefinition};
use crate::error::AppError;
use crate::routes::dev_containers::{
    DevContainerRefRequest, DevService, DevServiceListResponse, DevServiceLogRequest,
    DevServiceLogResponse, DevServiceStopRequest, DevServiceStopResponse, ProbeDevServiceRequest,
    ProbeDevServiceResponse, StartDevServicesRequest, StartDevServicesResponse,
};
use crate::routes::sessions::engine::kube::SessionKube;
use crate::routes::sessions::engine::model::format_utc_timestamp;

use super::exec::read_log_tail;
use super::exec_plan;
use super::protocol::{LoopbackMeta, ProbeMeta, RunnerMeta, StartMeta, StopMeta, parse_last_json};
use super::runtime::{self, RunningContainer};
use super::store;

fn service_not_found(name: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "dev_service_not_found",
        format!("service {name:?} is not registered in this dev container"),
    )
}

fn is_terminal(state: &str) -> bool {
    matches!(state, "exited" | "stopped" | "failed")
}

fn service_url(port: Option<u16>) -> Option<String> {
    port.map(|port| format!("http://127.0.0.1:{port}"))
}

fn service_cwd(spec: &DevEnvSpec) -> String {
    exec_plan::effective_relative_cwd(&spec.workdir, None)
}

fn env_for_service(spec: &DevEnvSpec, def: &ServiceDefinition) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for name in &def.env_names {
        if let Some(entry) = spec.env.iter().find(|entry| &entry.name == name) {
            pairs.push((name.clone(), entry.value.clone()));
        }
    }
    pairs
}

async fn stop_run(kube: &SessionKube, pod_name: &str, run_dir: &str) -> Result<StopMeta, AppError> {
    let outcome = kube
        .exec(
            pod_name,
            &exec_plan::stop_argv(run_dir),
            None,
            Duration::from_secs(exec_plan::STOP_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    Ok(parse_last_json::<StopMeta>(&outcome.stdout).unwrap_or_default())
}

async fn run_status_meta(
    kube: &SessionKube,
    pod_name: &str,
    run_dir: &str,
) -> Result<Option<RunnerMeta>, AppError> {
    let outcome = kube
        .exec(
            pod_name,
            &exec_plan::status_argv(run_dir),
            None,
            Duration::from_secs(exec_plan::STATUS_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    Ok(parse_last_json::<RunnerMeta>(&outcome.stdout))
}

fn apply_service_meta(service: &mut DevService, meta: &RunnerMeta) {
    match meta.status.as_str() {
        "done" => {
            service.exit_code = meta.exit_code;
            service.signal.clone_from(&meta.signal);
            service.timed_out = meta.timed_out;
            service.cancelled = meta.cancelled;
            service.ended_at = Some(format_utc_timestamp(
                meta.ended_epoch.unwrap_or_else(runtime::unix_now),
            ));
            if meta.cancelled || meta.timed_out {
                "stopped".clone_into(&mut service.state);
            } else {
                "exited".clone_into(&mut service.state);
            }
            if meta.timed_out && service.failure_reason.is_none() {
                service.failure_reason = Some("max_lifetime".to_owned());
            }
        }
        "failed" => {
            "failed".clone_into(&mut service.state);
            service.failure_reason.clone_from(&meta.error);
            service.ended_at = Some(format_utc_timestamp(
                meta.ended_epoch.unwrap_or_else(runtime::unix_now),
            ));
        }
        "exited" => {
            "exited".clone_into(&mut service.state);
            if service.ended_at.is_none() {
                service.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
            }
        }
        _ => {}
    }
}

fn mark_service_failed(service: &mut DevService, reason: &str, cancelled: bool) {
    "failed".clone_into(&mut service.state);
    service.failure_reason = Some(reason.to_owned());
    service.cancelled = cancelled;
    service.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
}

#[allow(clippy::too_many_lines)] // reason: one built-in start protocol over reuse, start and record.
async fn ensure_builtin(
    state: &AppState,
    tenant: &str,
    running: &RunningContainer,
    services: &mut Vec<DevService>,
    name: &'static str,
    port: u16,
) -> Result<(), AppError> {
    let now = runtime::unix_now();
    if let Some(existing) = services.iter().find(|service| service.name == name) {
        if existing.kind != name {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "dev_service_name_conflict",
                format!(
                    "service name {name:?} is already registered as a {} service",
                    existing.kind
                ),
            ));
        }
        let expired = existing.expires_at_epoch.is_some_and(|epoch| now >= epoch);
        if existing.state == "running" && !expired {
            return Ok(());
        }
    }
    let run_dir = exec_plan::service_run_dir(name);
    if services.iter().any(|service| service.name == name) {
        let _ = stop_run(&running.kube, &running.pod_name, &run_dir).await;
    }
    let start_argv = if name == "postgres" {
        exec_plan::postgres_start_argv(&run_dir, port)
    } else {
        exec_plan::redis_start_argv(&run_dir, port)
    };
    let outcome = running
        .kube
        .exec(
            &running.pod_name,
            &start_argv,
            None,
            Duration::from_secs(exec_plan::BUILTIN_START_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let meta: StartMeta = parse_last_json(&outcome.stdout).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_builtin_service_start_failed",
            format!("built-in service {name} produced no result line"),
        )
        .with_details(json!({
            "service": name,
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
        }))
    })?;
    let pid = meta.pid.filter(|pid| *pid > 0);
    if !meta.ok || pid.is_none() {
        let code = meta.error.as_deref().unwrap_or("start_failed");
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_builtin_service_start_failed",
            format!("built-in service {name} could not start: {code}"),
        )
        .with_details(json!({
            "service": name,
            "port": port,
            "error": code,
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
        })));
    }
    let max_lifetime = exec_plan::MAX_SERVICE_MAX_LIFETIME_SECONDS;
    let expires_epoch = now.saturating_add(i64::from(max_lifetime));
    let service = DevService {
        name: name.to_owned(),
        kind: name.to_owned(),
        argv: Vec::new(),
        port: Some(port),
        ready_path: None,
        cwd: ".".to_owned(),
        env_keys: Vec::new(),
        state: "running".to_owned(),
        pid,
        started_at: Some(format_utc_timestamp(now)),
        ended_at: None,
        exit_code: None,
        signal: None,
        timed_out: false,
        cancelled: false,
        max_lifetime_seconds: max_lifetime,
        expires_at: Some(format_utc_timestamp(expires_epoch)),
        expires_at_epoch: Some(expires_epoch),
        failure_reason: None,
        url: service_url(Some(port)),
    };
    store::upsert_service(&state.pool, tenant, &running.row.id, &service).await?;
    match services.iter_mut().find(|slot| slot.name == name) {
        Some(slot) => *slot = service,
        None => services.push(service),
    }
    Ok(())
}

/// Start (or reuse) the requested built-in services and return the env pairs exported to the
/// commanding child only.
///
/// # Errors
///
/// `dev_service_name_conflict` (`409`), `dev_builtin_service_start_failed` (`502`) and
/// database/runtime failures.
pub(crate) async fn ensure_builtins(
    state: &AppState,
    tenant: &str,
    running: &RunningContainer,
    requested: &[&'static str],
) -> Result<Vec<(String, String)>, AppError> {
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let mut services = running.row.services_list()?;
    let mut env_pairs = Vec::new();
    for name in requested {
        match *name {
            "postgres" => {
                ensure_builtin(
                    state,
                    tenant,
                    running,
                    &mut services,
                    "postgres",
                    exec_plan::POSTGRES_PORT,
                )
                .await?;
                env_pairs.push((
                    "DATABASE_URL".to_owned(),
                    exec_plan::POSTGRES_DSN.to_owned(),
                ));
                env_pairs.push((
                    "TEST_DATABASE_URL".to_owned(),
                    exec_plan::POSTGRES_DSN.to_owned(),
                ));
            }
            "redis" => {
                ensure_builtin(
                    state,
                    tenant,
                    running,
                    &mut services,
                    "redis",
                    exec_plan::REDIS_PORT,
                )
                .await?;
                env_pairs.push(("REDIS_URL".to_owned(), exec_plan::REDIS_DSN.to_owned()));
                env_pairs.push(("TEST_REDIS_URL".to_owned(), exec_plan::REDIS_DSN.to_owned()));
            }
            _ => {}
        }
    }
    Ok(env_pairs)
}

fn validate_requested_names(names: Option<&[String]>) -> Result<Option<Vec<String>>, AppError> {
    let Some(names) = names else {
        return Ok(None);
    };
    if names.is_empty() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_service_names_invalid",
            "names must not be empty; omit it to start every declared service".to_owned(),
        )
        .with_details(json!({ "field": "names" })));
    }
    let mut validated: Vec<String> = Vec::with_capacity(names.len());
    for (index, name) in names.iter().enumerate() {
        let field = format!("names[{index}]");
        let value =
            exec_plan::validate_service_name_value(name, &field, "dev_service_name_invalid")?;
        if validated.iter().any(|existing| existing == &value) {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "dev_service_names_invalid",
                format!("duplicate service name {value:?}"),
            )
            .with_details(json!({ "field": field })));
        }
        validated.push(value);
    }
    Ok(Some(validated))
}

#[allow(clippy::too_many_lines)] // reason: one bounded readiness protocol over status, listener check and HTTP probe.
async fn start_custom_service(
    spec: &DevEnvSpec,
    running: &RunningContainer,
    def: &ServiceDefinition,
    ready_timeout: u32,
    lifetime_override: Option<u32>,
) -> Result<DevService, AppError> {
    let name = exec_plan::validate_service_name_value(
        &def.name,
        "services.name",
        "dev_service_name_invalid",
    )?;
    if let Some(port) = def.port {
        exec_plan::validate_port(port)?;
    }
    let started_epoch = runtime::unix_now();
    let max_lifetime = lifetime_override.unwrap_or_else(|| {
        def.max_lifetime
            .unwrap_or(exec_plan::DEFAULT_SERVICE_MAX_LIFETIME_SECONDS)
    });
    let expires_epoch = started_epoch.saturating_add(i64::from(max_lifetime));
    let cwd_rel = service_cwd(spec);
    let workdir_abs = exec_plan::absolute_workdir(&cwd_rel);
    let env_pairs = env_for_service(spec, def);
    let env_keys: Vec<String> = env_pairs.iter().map(|(key, _)| key.clone()).collect();
    let run_dir = exec_plan::service_run_dir(&name);
    let start_argv = exec_plan::background_start_argv(
        &run_dir,
        u64::from(max_lifetime).saturating_mul(1000),
        &workdir_abs,
        &env_pairs,
        &def.argv,
    );
    let outcome = running
        .kube
        .exec(
            &running.pod_name,
            &start_argv,
            None,
            Duration::from_secs(exec_plan::SERVICE_START_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let meta: StartMeta = parse_last_json(&outcome.stdout).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_service_start_failed",
            format!("service {name:?} start script produced no result line"),
        )
        .with_details(json!({
            "service": name,
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
        }))
    })?;
    let pid = meta.pid.filter(|pid| *pid > 0);
    let mut service = DevService {
        name,
        kind: "custom".to_owned(),
        argv: def.argv.clone(),
        port: def.port,
        ready_path: def.ready_path.clone(),
        cwd: cwd_rel,
        env_keys,
        state: "starting".to_owned(),
        pid,
        started_at: Some(format_utc_timestamp(started_epoch)),
        ended_at: None,
        exit_code: None,
        signal: None,
        timed_out: false,
        cancelled: false,
        max_lifetime_seconds: max_lifetime,
        expires_at: Some(format_utc_timestamp(expires_epoch)),
        expires_at_epoch: Some(expires_epoch),
        failure_reason: None,
        url: service_url(def.port),
    };
    if !meta.ok || pid.is_none() {
        let code = meta.error.as_deref().unwrap_or("start_failed");
        mark_service_failed(&mut service, code, false);
        return Ok(service);
    }
    let Some(port) = def.port else {
        "running".clone_into(&mut service.state);
        return Ok(service);
    };
    let ready_path = def.ready_path.clone().unwrap_or_else(|| "/".to_owned());
    let deadline = Instant::now() + Duration::from_secs(u64::from(ready_timeout));
    let mut last_error: Option<String> = None;
    loop {
        let status_meta = run_status_meta(&running.kube, &running.pod_name, &run_dir).await?;
        if let Some(status) =
            status_meta.filter(|status| status.status != "running" && !status.status.is_empty())
        {
            apply_service_meta(&mut service, &status);
            "failed".clone_into(&mut service.state);
            if service.failure_reason.is_none() {
                service.failure_reason = Some("process_exited".to_owned());
            }
            if service.ended_at.is_none() {
                service.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
            }
            return Ok(service);
        }
        let check_outcome = running
            .kube
            .exec(
                &running.pod_name,
                &exec_plan::loopback_check_argv(port),
                None,
                Duration::from_secs(exec_plan::STATUS_TIMEOUT_SECONDS),
            )
            .await
            .map_err(runtime::map_kube_error)?;
        if let Some(check) = parse_last_json::<LoopbackMeta>(&check_outcome.stdout) {
            if check.not_loopback || (check.listening && !check.loopback) {
                let _ = stop_run(&running.kube, &running.pod_name, &run_dir).await;
                mark_service_failed(&mut service, "not_loopback", true);
                return Ok(service);
            }
            if check.listening && check.loopback {
                let probe_argv = exec_plan::probe_argv(port, &ready_path, 2, pid);
                let probe_outcome = running
                    .kube
                    .exec_with_cap(
                        &running.pod_name,
                        &probe_argv,
                        None,
                        Duration::from_secs(5),
                        4096,
                        exec_plan::PROBE_BODY_CAP_BYTES,
                    )
                    .await
                    .map_err(runtime::map_kube_error)?;
                if let Some(probe) = parse_last_json::<ProbeMeta>(&probe_outcome.stdout) {
                    if probe.reachable {
                        "running".clone_into(&mut service.state);
                        service.failure_reason = None;
                        return Ok(service);
                    }
                    if probe.pid_alive == Some(false) {
                        let _ = stop_run(&running.kube, &running.pod_name, &run_dir).await;
                        mark_service_failed(&mut service, "process_exited", false);
                        return Ok(service);
                    }
                    last_error = probe.error;
                }
            }
        }
        if Instant::now() >= deadline {
            let _ = stop_run(&running.kube, &running.pod_name, &run_dir).await;
            let reason = match last_error.as_deref() {
                Some(error) if !error.is_empty() => format!("ready_timeout: {error}"),
                _ => "ready_timeout".to_owned(),
            };
            mark_service_failed(&mut service, &reason, false);
            return Ok(service);
        }
        tokio::time::sleep(Duration::from_millis(exec_plan::READY_POLL_INTERVAL_MS)).await;
    }
}

/// Start the resolved spec's loopback services in the dev container.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running`/`dev_service_port_in_use` (`409`), `dev_container_expired`
/// (`410`), `dev_service_start_failed` (`502`) and database/runtime failures.
#[allow(clippy::too_many_lines)] // reason: one linear validate -> selection -> launch -> record flow.
pub async fn start_services(
    state: &AppState,
    tenant: &str,
    req: &StartDevServicesRequest,
) -> Result<StartDevServicesResponse, AppError> {
    let requested_names = validate_requested_names(req.names.as_deref())?;
    let ready_timeout = exec_plan::validate_ready_timeout(req.ready_timeout_seconds)?;
    let lifetime_override = match req.max_lifetime_seconds {
        Some(seconds) => Some(exec_plan::validate_service_lifetime(Some(seconds))?),
        None => None,
    };
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let spec = &running.spec;
    let selected: Vec<ServiceDefinition> = match requested_names.as_deref() {
        Some(names) => {
            let mut definitions = Vec::with_capacity(names.len());
            for name in names {
                let Some(definition) = spec.services.iter().find(|service| &service.name == name)
                else {
                    return Err(service_not_found(name));
                };
                definitions.push(definition.clone());
            }
            definitions
        }
        None => spec.services.clone(),
    };
    if selected.len() > exec_plan::MAX_DEV_SERVICES {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_service_limit",
            format!(
                "at most {} services may run in one dev container",
                exec_plan::MAX_DEV_SERVICES
            ),
        )
        .with_details(json!({ "field": "services" })));
    }
    let existing = running.row.services_list()?;
    let mut seen_ports: Vec<u16> = Vec::new();
    for definition in &selected {
        if let Some(port) = definition.port {
            if seen_ports.contains(&port) {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "dev_service_port_in_use",
                    format!("port {port} is requested by more than one service"),
                )
                .with_details(json!({ "port": port })));
            }
            if let Some(existing_service) = existing.iter().find(|service| {
                service.name != definition.name
                    && service.port == Some(port)
                    && matches!(service.state.as_str(), "starting" | "running")
            }) {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "dev_service_port_in_use",
                    format!(
                        "port {port} is already held by service {}",
                        existing_service.name
                    ),
                )
                .with_details(json!({ "port": port })));
            }
            seen_ports.push(port);
        }
    }
    let mut all_services = existing;
    let mut results: Vec<DevService> = Vec::with_capacity(selected.len());
    let now = runtime::unix_now();
    for definition in &selected {
        if let Some(existing_service) = all_services
            .iter()
            .find(|service| service.name == definition.name && service.kind == "custom")
        {
            let expired = existing_service
                .expires_at_epoch
                .is_some_and(|epoch| now >= epoch);
            if existing_service.state == "running" && !expired {
                results.push(existing_service.clone());
                continue;
            }
        }
        let service =
            start_custom_service(spec, &running, definition, ready_timeout, lifetime_override)
                .await?;
        store::upsert_service(&state.pool, tenant, &running.row.id, &service).await?;
        match all_services
            .iter_mut()
            .find(|slot| slot.name == service.name)
        {
            Some(slot) => *slot = service.clone(),
            None => all_services.push(service.clone()),
        }
        results.push(service);
    }
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    let ready = results.iter().all(|service| service.state == "running");
    let any_running = results.iter().any(|service| service.state == "running");
    let result = if ready {
        "ready"
    } else if any_running {
        "partial"
    } else {
        "failed"
    };
    let reason = if ready {
        None
    } else {
        results
            .iter()
            .find_map(|service| service.failure_reason.clone())
    };
    Ok(StartDevServicesResponse {
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        result: result.to_owned(),
        ready,
        services: results,
        reason,
    })
}

/// List services managed in the dev container, refreshing active runs and enforcing lifetime
/// ceilings.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid` (`400`), `dev_env_not_found` (`404`) and
/// database/runtime failures.
pub async fn list_services(
    state: &AppState,
    tenant: &str,
    req: &DevContainerRefRequest,
) -> Result<DevServiceListResponse, AppError> {
    let row = runtime::require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let mut services = row.services_list()?;
    if row.state == "running"
        && let Some(pod_name) = row.pod_name.as_deref()
        && let Ok(kube) = runtime::kube_from_env()
    {
        let now = runtime::unix_now();
        for service in &mut services {
            if !matches!(service.state.as_str(), "starting" | "running") {
                continue;
            }
            let run_dir = exec_plan::service_run_dir(&service.name);
            if service.expires_at_epoch.is_some_and(|epoch| now >= epoch) {
                let _ = stop_run(&kube, pod_name, &run_dir).await;
                "stopped".clone_into(&mut service.state);
                service.timed_out = true;
                service.cancelled = true;
                service.ended_at = Some(format_utc_timestamp(now));
                if service.failure_reason.is_none() {
                    service.failure_reason = Some("max_lifetime".to_owned());
                }
                let _ = store::upsert_service(&state.pool, tenant, &row.id, &*service).await;
                continue;
            }
            if service.kind != "custom" {
                continue;
            }
            match run_status_meta(&kube, pod_name, &run_dir).await {
                Ok(Some(meta)) if meta.status != "running" && !meta.status.is_empty() => {
                    apply_service_meta(service, &meta);
                    let _ = store::upsert_service(&state.pool, tenant, &row.id, &*service).await;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(service = %service.name, error = %error, "dev container: service status refresh failed");
                }
            }
        }
    } else {
        for service in &mut services {
            if !is_terminal(&service.state) {
                "stopped".clone_into(&mut service.state);
                if service.failure_reason.is_none() {
                    service.failure_reason = Some("container_not_running".to_owned());
                }
            }
        }
    }
    Ok(DevServiceListResponse {
        id: row.id,
        workspace_id: row.workspace_id,
        services,
    })
}

/// Read the bounded log tail of one service.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`) and runtime failures
/// (`502`).
pub async fn service_log(
    state: &AppState,
    tenant: &str,
    req: &DevServiceLogRequest,
) -> Result<DevServiceLogResponse, AppError> {
    let name =
        exec_plan::validate_service_name_value(&req.name, "name", "dev_service_name_invalid")?;
    let tail_bytes = exec_plan::validate_log_tail(req.tail_bytes)?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let mut services = running.row.services_list()?;
    let Some(index) = services.iter().position(|service| service.name == name) else {
        return Err(service_not_found(&name));
    };
    if !is_terminal(&services[index].state) && services[index].kind == "custom" {
        let run_dir = exec_plan::service_run_dir(&name);
        let meta = run_status_meta(&running.kube, &running.pod_name, &run_dir)
            .await
            .ok()
            .flatten();
        if let Some(meta) = meta.filter(|meta| meta.status != "running" && !meta.status.is_empty())
        {
            apply_service_meta(&mut services[index], &meta);
            let _ =
                store::upsert_service(&state.pool, tenant, &running.row.id, &services[index]).await;
        }
    }
    let state_name = services[index].state.clone();
    let run_dir = exec_plan::service_run_dir(&name);
    let log_path = exec_plan::run_log_path(&run_dir);
    let (log, truncated, size_bytes) =
        read_log_tail(&running.kube, &running.pod_name, &log_path, tail_bytes).await?;
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(DevServiceLogResponse {
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        name,
        state: state_name,
        log,
        truncated,
        size_bytes,
    })
}

/// Stop one service's process group and record the stopped state.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`),
/// `dev_service_stop_failed` (`502`) and database/runtime failures.
pub async fn stop_service(
    state: &AppState,
    tenant: &str,
    req: &DevServiceStopRequest,
) -> Result<DevServiceStopResponse, AppError> {
    let name =
        exec_plan::validate_service_name_value(&req.name, "name", "dev_service_name_invalid")?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let services = running.row.services_list()?;
    let Some(mut service) = services.into_iter().find(|service| service.name == name) else {
        return Err(service_not_found(&name));
    };
    if is_terminal(&service.state) {
        return Ok(DevServiceStopResponse {
            id: running.row.id,
            workspace_id: running.row.workspace_id,
            name,
            service,
            stopped: true,
            forced: false,
            already_gone: true,
            process_group_gone: true,
        });
    }
    let run_dir = exec_plan::service_run_dir(&name);
    let meta = stop_run(&running.kube, &running.pod_name, &run_dir).await?;
    if !meta.ok {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_service_stop_failed",
            format!("service {name:?} stop script reported failure"),
        ));
    }
    let status_meta = if service.kind == "custom" {
        run_status_meta(&running.kube, &running.pod_name, &run_dir)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    if let Some(status) =
        status_meta.filter(|status| status.status != "running" && !status.status.is_empty())
    {
        apply_service_meta(&mut service, &status);
    }
    if !is_terminal(&service.state) {
        "stopped".clone_into(&mut service.state);
        service.cancelled = true;
        service.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
    }
    let updated = store::upsert_service(&state.pool, tenant, &running.row.id, &service).await?;
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(DevServiceStopResponse {
        id: updated.id,
        workspace_id: updated.workspace_id,
        name,
        service,
        stopped: meta.stopped || meta.process_group_gone,
        forced: meta.forced,
        already_gone: meta.already_gone,
        process_group_gone: meta.process_group_gone,
    })
}

/// Probe one loopback service/port inside the dev container.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`),
/// `dev_service_probe_failed` (`502`) and database/runtime failures.
#[allow(clippy::too_many_lines)] // reason: one validated target resolution -> probe -> result flow.
pub async fn probe_service(
    state: &AppState,
    tenant: &str,
    req: &ProbeDevServiceRequest,
) -> Result<ProbeDevServiceResponse, AppError> {
    let path = exec_plan::validate_probe_path(req.path.as_deref())?;
    let timeout = exec_plan::validate_probe_timeout(req.timeout_seconds)?;
    let name = match req.name.as_deref() {
        Some(raw) => Some(exec_plan::validate_service_name_value(
            raw,
            "name",
            "dev_service_name_invalid",
        )?),
        None => None,
    };
    let explicit_port = match req.port {
        Some(port) => Some(exec_plan::validate_port(port)?),
        None => None,
    };
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let services = running.row.services_list()?;
    let (port, pid) = match name.as_deref() {
        Some(name) => {
            let Some(service) = services.iter().find(|service| service.name == name) else {
                return Err(service_not_found(name));
            };
            let Some(service_port) = service.port else {
                return Err(AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "dev_service_probe_target_invalid",
                    format!("service {name:?} declares no loopback port"),
                )
                .with_details(json!({ "field": "name" })));
            };
            exec_plan::validate_port(service_port)?;
            if let Some(requested) = explicit_port
                && requested != service_port
            {
                return Err(AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "dev_service_probe_target_invalid",
                    format!(
                        "service port {service_port} does not match the requested port {requested}"
                    ),
                )
                .with_details(json!({ "field": "port" })));
            }
            (service_port, service.pid)
        }
        None => {
            let Some(port) = explicit_port else {
                return Err(AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "dev_service_probe_target_invalid",
                    "supply name or port to probe".to_owned(),
                )
                .with_details(json!({ "field": "port" })));
            };
            (port, None)
        }
    };
    let probe_argv = exec_plan::probe_argv(port, &path, timeout, pid);
    let outcome = running
        .kube
        .exec_with_cap(
            &running.pod_name,
            &probe_argv,
            None,
            Duration::from_secs(u64::from(timeout).saturating_add(5)),
            4096,
            exec_plan::PROBE_BODY_CAP_BYTES,
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let Some(parsed) = parse_last_json::<ProbeMeta>(&outcome.stdout) else {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_service_probe_failed",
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
    let body = if parsed.reachable {
        outcome.stderr
    } else {
        String::new()
    };
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(ProbeDevServiceResponse {
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        name,
        port,
        path,
        reachable: parsed.reachable,
        status: parsed.status,
        body,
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
