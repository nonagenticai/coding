//! Dev-container exec, cancellation and background commands (U11 P1/P2).
//!
//! Every command is validated purely before any Pod call. Foreground exec runs under the bash
//! supervisor in [`super::exec_plan`]: the child runs in its own process group with the
//! requested cwd and bounded non-secret env additions, the supervisor enforces the timeout and
//! the caller can cancel by execution id (`/api/dev-envs/exec/cancel`) without touching the
//! container. Background commands reuse the same supervisor in detached `bg` mode; their logs
//! stay readable after exit and their process group is stopped by the stop endpoint or by Pod
//! deletion. The result carries bounded output tails (32 KiB stdout / 16 KiB stderr), truncation
//! flags, exit code, signal, duration, timeout and cancellation state.

#![allow(clippy::similar_names)] // reason: wire field names (exec_id/id/command_id) follow the API contract.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::json;

use crate::AppState;
use crate::error::AppError;
use crate::routes::dev_containers::{
    CancelDevExecRequest, CancelDevExecResponse, DevBackgroundCommand, DevCommandListResponse,
    DevCommandLogRequest, DevCommandLogResponse, DevCommandStopRequest, DevCommandStopResponse,
    DevContainerRefRequest, DevExecResponse, ExecDevContainerRequest, StartDevCommandRequest,
    StartDevCommandResponse,
};
use crate::routes::sessions::engine::kube::SessionKube;
use crate::routes::sessions::engine::model::format_utc_timestamp;

use super::exec_plan;
use super::protocol::{RunnerMeta, StartMeta, StopMeta, parse_last_json};
use super::runtime;
use super::services;
use super::store;

fn exec_failed(message: impl Into<String>, details: serde_json::Value) -> AppError {
    AppError::coded(StatusCode::BAD_GATEWAY, "dev_exec_failed", message.into())
        .with_details(details)
}

fn cwd_unavailable(cwd: &str) -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_exec_cwd_unavailable",
        format!("cwd {cwd:?} does not exist inside the dev container"),
    )
    .with_details(json!({ "field": "cwd", "cwd": cwd }))
}

fn command_not_found(command_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "dev_command_not_found",
        format!("background command {command_id:?} is not registered in this dev container"),
    )
}

/// Merge user env additions with built-in service DSNs; service DSNs win on key collision.
fn merge_env(user: &[(String, String)], builtin: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut merged = user.to_vec();
    for (name, value) in builtin {
        match merged.iter().position(|(key, _)| key == &name) {
            Some(index) => merged[index] = (name, value),
            None => merged.push((name, value)),
        }
    }
    merged
}

/// Execute a shell command or direct argv inside the workspace's dev container.
///
/// # Errors
///
/// Typed `400` validation refusals naming the field, `dev_env_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`), built-in service start
/// failures (`502`), `dev_exec_failed` (`502`) and database/runtime failures.
#[allow(clippy::too_many_lines)] // reason: one linear validate -> services -> supervise -> collect flow.
pub async fn exec(
    state: &AppState,
    tenant: &str,
    req: &ExecDevContainerRequest,
) -> Result<DevExecResponse, AppError> {
    let validated = exec_plan::validate_exec_request(
        req.command.as_deref(),
        req.argv.as_deref(),
        req.cwd.as_deref(),
        req.env.as_ref(),
        req.timeout_seconds,
        req.exec_id.as_deref(),
        req.services.as_ref(),
    )?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let builtin_env =
        services::ensure_builtins(state, tenant, &running, &validated.command.services).await?;
    let env_pairs = merge_env(&validated.command.env, builtin_env);
    let env_keys: Vec<String> = env_pairs.iter().map(|(name, _)| name.clone()).collect();
    let service_names: Vec<String> = validated
        .command
        .services
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let relative_cwd =
        exec_plan::effective_relative_cwd(&running.spec.workdir, validated.command.cwd.as_deref());
    let workdir = exec_plan::absolute_workdir(&relative_cwd);
    let run_dir = exec_plan::exec_run_dir(&validated.exec_id);
    let timeout_ms = u64::from(validated.timeout_seconds).saturating_mul(1000);
    let argv = exec_plan::foreground_argv(
        &run_dir,
        timeout_ms,
        &workdir,
        &env_pairs,
        &validated.command.command_argv,
    );
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    let started = Instant::now();
    let client_timeout = Duration::from_secs(
        u64::from(validated.timeout_seconds).saturating_add(exec_plan::EXEC_TIMEOUT_GRACE_SECONDS),
    );
    let outcome = running
        .kube
        .exec_with_cap(
            &running.pod_name,
            &argv,
            None,
            client_timeout,
            exec_plan::SUPERVISOR_STDOUT_CAP,
            exec_plan::SUPERVISOR_STDERR_CAP,
        )
        .await
        .map_err(runtime::map_kube_error)?;
    if outcome.timed_out {
        let _ = running
            .kube
            .exec(
                &running.pod_name,
                &exec_plan::stop_argv(&run_dir),
                None,
                Duration::from_secs(exec_plan::STOP_TIMEOUT_SECONDS),
            )
            .await;
    }
    let meta = match parse_last_json::<RunnerMeta>(&outcome.stdout) {
        Some(meta) => meta,
        None if outcome.timed_out => RunnerMeta {
            status: "done".to_owned(),
            signal: Some("SIGKILL".to_owned()),
            timed_out: true,
            ..RunnerMeta::default()
        },
        None => {
            return Err(exec_failed(
                "dev container command produced no result line",
                json!({
                    "exec_id": validated.exec_id,
                    "stdout": outcome.stdout,
                    "stderr": outcome.stderr,
                    "exit_code": outcome.exit_code,
                    "reason": outcome.reason,
                }),
            ));
        }
    };
    if meta.status == "failed" {
        let code = meta.error.as_deref().unwrap_or("failed");
        if code == "cwd_unavailable" {
            return Err(cwd_unavailable(&relative_cwd));
        }
        return Err(exec_failed(
            format!("dev container command could not start: {code}"),
            json!({ "exec_id": validated.exec_id, "error": code }),
        ));
    }
    let collect = exec_plan::collect_argv(
        &run_dir,
        exec_plan::MAX_EXEC_STDOUT_BYTES,
        exec_plan::MAX_EXEC_STDERR_BYTES,
    );
    let collected = running
        .kube
        .exec_with_cap(
            &running.pod_name,
            &collect,
            None,
            Duration::from_secs(exec_plan::COLLECT_TIMEOUT_SECONDS),
            exec_plan::MAX_EXEC_STDOUT_BYTES.saturating_add(1),
            exec_plan::MAX_EXEC_STDERR_BYTES.saturating_add(1),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let (stdout, stdout_truncated) = exec_plan::bounded_tail(
        &collected.stdout,
        meta.stdout_bytes,
        exec_plan::MAX_EXEC_STDOUT_BYTES,
    );
    let (stderr, stderr_truncated) = exec_plan::bounded_tail(
        &collected.stderr,
        meta.stderr_bytes,
        exec_plan::MAX_EXEC_STDERR_BYTES,
    );
    let timed_out = meta.timed_out || outcome.timed_out;
    let cancelled = meta.cancelled;
    let exit_code = meta.exit_code;
    let success = exit_code == Some(0) && !timed_out && !cancelled;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DevExecResponse {
        contract: exec_plan::DEV_EXEC_CONTRACT.to_owned(),
        exec_id: validated.exec_id,
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        mode: validated.command.mode.to_owned(),
        command: validated.command.command,
        argv: validated.command.command_argv,
        cwd: relative_cwd,
        timeout_seconds: validated.timeout_seconds,
        exit_code,
        signal: meta.signal,
        success,
        duration_ms,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        cancelled,
        env_keys,
        services: service_names,
    })
}

/// Cancel a running foreground exec by its execution id; kills its process group.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_exec_id_invalid` (`400`), `dev_env_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`),
/// `dev_exec_cancel_failed` (`502`) and database/runtime failures.
pub async fn cancel_exec(
    state: &AppState,
    tenant: &str,
    req: &CancelDevExecRequest,
) -> Result<CancelDevExecResponse, AppError> {
    let exec_id = exec_plan::validate_exec_id(Some(&req.exec_id))?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let run_dir = exec_plan::exec_run_dir(&exec_id);
    let outcome = running
        .kube
        .exec(
            &running.pod_name,
            &exec_plan::stop_argv(&run_dir),
            None,
            Duration::from_secs(exec_plan::STOP_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let meta: StopMeta = parse_last_json(&outcome.stdout).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_exec_cancel_failed",
            "cancel script produced no result line",
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
        }))
    })?;
    if !meta.ok {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_exec_cancel_failed",
            "cancel script reported failure",
        ));
    }
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(CancelDevExecResponse {
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        exec_id,
        cancelled: meta.cancelled,
        forced: meta.forced,
        already_gone: meta.already_gone,
        process_group_gone: meta.process_group_gone,
        reason: meta.reason,
    })
}

fn next_command_id(commands: &[DevBackgroundCommand]) -> String {
    let mut index = 1u32;
    loop {
        let candidate = format!("cmd-{index}");
        if !commands.iter().any(|command| command.id == candidate) {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

fn apply_command_meta(command: &mut DevBackgroundCommand, meta: &RunnerMeta) -> bool {
    match meta.status.as_str() {
        "running" => false,
        "done" => {
            command.exit_code = meta.exit_code;
            command.signal.clone_from(&meta.signal);
            command.timed_out = meta.timed_out;
            command.cancelled = meta.cancelled;
            command.ended_at = Some(format_utc_timestamp(
                meta.ended_epoch.unwrap_or_else(runtime::unix_now),
            ));
            if meta.cancelled || meta.timed_out {
                "stopped".clone_into(&mut command.state);
            } else {
                "exited".clone_into(&mut command.state);
            }
            if meta.timed_out && command.failure_reason.is_none() {
                command.failure_reason = Some("timeout".to_owned());
            }
            true
        }
        "failed" => {
            "failed".clone_into(&mut command.state);
            command.failure_reason.clone_from(&meta.error);
            command.ended_at = Some(format_utc_timestamp(
                meta.ended_epoch.unwrap_or_else(runtime::unix_now),
            ));
            true
        }
        "exited" => {
            "exited".clone_into(&mut command.state);
            if command.ended_at.is_none() {
                command.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
            }
            true
        }
        _ => false,
    }
}

async fn refresh_command(
    kube: &SessionKube,
    pod_name: &str,
    command: &mut DevBackgroundCommand,
) -> Result<bool, AppError> {
    let run_dir = exec_plan::command_run_dir(&command.id);
    let outcome = kube
        .exec(
            pod_name,
            &exec_plan::status_argv(&run_dir),
            None,
            Duration::from_secs(exec_plan::STATUS_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let Some(meta) = parse_last_json::<RunnerMeta>(&outcome.stdout) else {
        return Ok(false);
    };
    Ok(apply_command_meta(command, &meta))
}

/// Read the bounded tail of a log file inside the container.
///
/// # Errors
///
/// Kubernetes exec failures (`502`) and database/runtime failures.
#[allow(clippy::similar_names)] // reason: cap/tail/log names mirror the wire contract.
pub(crate) async fn read_log_tail(
    kube: &SessionKube,
    pod_name: &str,
    log_path: &str,
    tail_bytes: u32,
) -> Result<(String, bool, u64), AppError> {
    let cap = usize::try_from(tail_bytes).unwrap_or(usize::MAX);
    let argv = exec_plan::log_tail_argv(log_path, tail_bytes);
    let outcome = kube
        .exec_with_cap(
            pod_name,
            &argv,
            None,
            Duration::from_secs(exec_plan::COLLECT_TIMEOUT_SECONDS),
            cap.saturating_add(1),
            64,
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let parsed = outcome.stderr.trim().parse::<u64>().ok();
    let raw_len = u64::try_from(outcome.stdout.len()).unwrap_or(u64::MAX);
    let size_bytes = parsed.unwrap_or(raw_len);
    let (log, truncated) = exec_plan::bounded_tail(&outcome.stdout, Some(size_bytes), cap);
    Ok((log, truncated, size_bytes))
}

/// Start a shell command or direct argv in the background inside the dev container.
///
/// # Errors
///
/// Typed `400` validation refusals, `dev_env_not_found` (`404`), `dev_container_not_running`
/// (`409`), `dev_container_expired` (`410`), `dev_command_limit` (`409`), built-in service start
/// failures (`502`), `dev_command_start_failed` (`502`) and database/runtime failures.
#[allow(clippy::too_many_lines)] // reason: one linear validate -> services -> start -> record flow.
pub async fn start_command(
    state: &AppState,
    tenant: &str,
    req: &StartDevCommandRequest,
) -> Result<StartDevCommandResponse, AppError> {
    let validated = exec_plan::validate_command(
        req.command.as_deref(),
        req.argv.as_deref(),
        req.cwd.as_deref(),
        req.env.as_ref(),
        req.services.as_ref(),
    )?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let existing = running.row.commands_list()?;
    if existing.len() >= exec_plan::MAX_DEV_COMMANDS {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_command_limit",
            format!(
                "a dev container may record at most {} background commands",
                exec_plan::MAX_DEV_COMMANDS
            ),
        ));
    }
    let builtin_env =
        services::ensure_builtins(state, tenant, &running, &validated.services).await?;
    let env_pairs = merge_env(&validated.env, builtin_env);
    let env_keys: Vec<String> = env_pairs.iter().map(|(name, _)| name.clone()).collect();
    let command_id = next_command_id(&existing);
    let relative_cwd =
        exec_plan::effective_relative_cwd(&running.spec.workdir, validated.cwd.as_deref());
    let workdir = exec_plan::absolute_workdir(&relative_cwd);
    let run_dir = exec_plan::command_run_dir(&command_id);
    let argv = exec_plan::background_start_argv(
        &run_dir,
        0,
        &workdir,
        &env_pairs,
        &validated.command_argv,
    );
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    let outcome = running
        .kube
        .exec(
            &running.pod_name,
            &argv,
            None,
            Duration::from_secs(exec_plan::SERVICE_START_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let meta: StartMeta = parse_last_json(&outcome.stdout).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_command_start_failed",
            "background start script produced no result line",
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
        }))
    })?;
    let pid = meta.pid.filter(|pid| *pid > 0);
    if !meta.ok || pid.is_none() {
        let code = meta.error.as_deref().unwrap_or("start_failed");
        if code == "cwd_unavailable" {
            return Err(cwd_unavailable(&relative_cwd));
        }
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_command_start_failed",
            format!("background command could not be started: {code}"),
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
        })));
    }
    let command = DevBackgroundCommand {
        id: command_id,
        mode: validated.mode.to_owned(),
        command: validated.command,
        argv: validated.command_argv,
        cwd: relative_cwd,
        env_keys,
        state: "running".to_owned(),
        pid,
        started_at: Some(format_utc_timestamp(runtime::unix_now())),
        ended_at: None,
        exit_code: None,
        signal: None,
        timed_out: false,
        cancelled: false,
        failure_reason: None,
    };
    let updated = store::upsert_command(&state.pool, tenant, &running.row.id, &command).await?;
    Ok(StartDevCommandResponse {
        id: updated.id,
        workspace_id: updated.workspace_id,
        command,
    })
}

/// List background commands started in the dev container, refreshing active runs.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid` (`400`), `dev_env_not_found` (`404`) and
/// database/runtime failures.
pub async fn list_commands(
    state: &AppState,
    tenant: &str,
    req: &DevContainerRefRequest,
) -> Result<DevCommandListResponse, AppError> {
    let row = runtime::require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let mut commands = row.commands_list()?;
    if row.state == "running"
        && let Some(pod_name) = row.pod_name.as_deref()
        && let Ok(kube) = runtime::kube_from_env()
    {
        for command in &mut commands {
            if !matches!(command.state.as_str(), "starting" | "running") {
                continue;
            }
            match refresh_command(&kube, pod_name, command).await {
                Ok(true) => {
                    if let Err(error) =
                        store::upsert_command(&state.pool, tenant, &row.id, &*command).await
                    {
                        tracing::warn!(command = %command.id, error = %error, "dev container: command refresh was not stored");
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(command = %command.id, error = %error, "dev container: command status refresh failed");
                }
            }
        }
    } else {
        for command in &mut commands {
            if matches!(command.state.as_str(), "starting" | "running") {
                "stopped".clone_into(&mut command.state);
                if command.failure_reason.is_none() {
                    command.failure_reason = Some("container_not_running".to_owned());
                }
            }
        }
    }
    Ok(DevCommandListResponse {
        id: row.id,
        workspace_id: row.workspace_id,
        commands,
    })
}

/// Read the bounded log tail of one background command (readable after exit while the container
/// is running).
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_command_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`) and runtime failures
/// (`502`).
pub async fn command_log(
    state: &AppState,
    tenant: &str,
    req: &DevCommandLogRequest,
) -> Result<DevCommandLogResponse, AppError> {
    let command_id = exec_plan::validate_service_name_value(
        &req.command_id,
        "command_id",
        "dev_command_id_invalid",
    )?;
    let tail_bytes = exec_plan::validate_log_tail(req.tail_bytes)?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let mut commands = running.row.commands_list()?;
    let Some(index) = commands.iter().position(|command| command.id == command_id) else {
        return Err(command_not_found(&command_id));
    };
    if matches!(commands[index].state.as_str(), "starting" | "running") {
        match refresh_command(&running.kube, &running.pod_name, &mut commands[index]).await {
            Ok(true) => {
                let _ =
                    store::upsert_command(&state.pool, tenant, &running.row.id, &commands[index])
                        .await;
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(command = %command_id, error = %error, "dev container: command status refresh failed");
            }
        }
    }
    let state_name = commands[index].state.clone();
    let run_dir = exec_plan::command_run_dir(&command_id);
    let log_path = exec_plan::run_log_path(&run_dir);
    let (log, truncated, size_bytes) =
        read_log_tail(&running.kube, &running.pod_name, &log_path, tail_bytes).await?;
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(DevCommandLogResponse {
        id: running.row.id,
        workspace_id: running.row.workspace_id,
        command_id,
        state: state_name,
        log,
        truncated,
        size_bytes,
    })
}

/// Stop a background command's process group and record the stopped state.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_command_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`),
/// `dev_command_stop_failed` (`502`) and database/runtime failures.
pub async fn stop_command(
    state: &AppState,
    tenant: &str,
    req: &DevCommandStopRequest,
) -> Result<DevCommandStopResponse, AppError> {
    let command_id = exec_plan::validate_service_name_value(
        &req.command_id,
        "command_id",
        "dev_command_id_invalid",
    )?;
    let running = runtime::require_running_container(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let commands = running.row.commands_list()?;
    let Some(mut command) = commands
        .into_iter()
        .find(|command| command.id == command_id)
    else {
        return Err(command_not_found(&command_id));
    };
    if matches!(command.state.as_str(), "exited" | "stopped" | "failed") {
        return Ok(DevCommandStopResponse {
            id: running.row.id,
            workspace_id: running.row.workspace_id,
            command_id,
            stopped: true,
            forced: false,
            already_gone: true,
            process_group_gone: true,
            command,
        });
    }
    let run_dir = exec_plan::command_run_dir(&command_id);
    let outcome = running
        .kube
        .exec(
            &running.pod_name,
            &exec_plan::stop_argv(&run_dir),
            None,
            Duration::from_secs(exec_plan::STOP_TIMEOUT_SECONDS),
        )
        .await
        .map_err(runtime::map_kube_error)?;
    let meta: StopMeta = parse_last_json(&outcome.stdout).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_command_stop_failed",
            "stop script produced no result line",
        )
        .with_details(json!({
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "exit_code": outcome.exit_code,
        }))
    })?;
    if !meta.ok {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "dev_command_stop_failed",
            "stop script reported failure",
        ));
    }
    let _ = refresh_command(&running.kube, &running.pod_name, &mut command).await;
    if !matches!(command.state.as_str(), "exited" | "stopped" | "failed") {
        "stopped".clone_into(&mut command.state);
        command.cancelled = true;
        command.ended_at = Some(format_utc_timestamp(runtime::unix_now()));
    }
    let updated = store::upsert_command(&state.pool, tenant, &running.row.id, &command).await?;
    let _ = store::touch(&state.pool, tenant, &running.row.id).await;
    Ok(DevCommandStopResponse {
        id: updated.id,
        workspace_id: updated.workspace_id,
        command_id,
        stopped: true,
        forced: meta.forced,
        already_gone: meta.already_gone,
        process_group_gone: meta.process_group_gone,
        command,
    })
}
