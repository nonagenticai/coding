//! JSON shapes printed by the fixed scripts in [`super::exec_plan`], and the one-line parser.

use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Result metadata printed by the runner script (and written to `result.json`).
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped run flags, each independently reported.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct RunnerMeta {
    /// `running`, `done`, `failed` or `exited`.
    #[serde(default)]
    pub status: String,
    /// Exit code when the process exited normally.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Termination signal label when the process was signalled.
    #[serde(default)]
    pub signal: Option<String>,
    /// True when the supervisor's timeout killed the process group.
    #[serde(default)]
    pub timed_out: bool,
    /// True when the process group was cancelled or stopped.
    #[serde(default)]
    pub cancelled: bool,
    /// Total stdout bytes captured on disk.
    #[serde(default)]
    pub stdout_bytes: Option<u64>,
    /// Total stderr bytes captured on disk.
    #[serde(default)]
    pub stderr_bytes: Option<u64>,
    /// Unix-seconds end time reported by the runner.
    #[serde(default)]
    pub ended_epoch: Option<i64>,
    /// Runner failure code (`cwd_unavailable`, ...).
    #[serde(default)]
    pub error: Option<String>,
}

/// Result of the stop/cancel script.
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped stop flags, each independently reported.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct StopMeta {
    /// Script completed.
    #[serde(default)]
    pub ok: bool,
    /// A running process group was signalled.
    #[serde(default)]
    pub cancelled: bool,
    /// The process group is stopped/gone.
    #[serde(default)]
    pub stopped: bool,
    /// The process had already finished before the stop call.
    #[serde(default)]
    pub already_gone: bool,
    /// SIGKILL was required.
    #[serde(default)]
    pub forced: bool,
    /// No process in the group remains.
    #[serde(default)]
    pub process_group_gone: bool,
    /// Why no process group was stopped (`already_finished`, `not_started`, ...).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Result of a background start script (or built-in service start script).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct StartMeta {
    /// Start succeeded.
    #[serde(default)]
    pub ok: bool,
    /// Process group leader pid inside the container.
    #[serde(default)]
    pub pid: Option<i64>,
    /// Failure code when `ok` is false.
    #[serde(default)]
    pub error: Option<String>,
}

/// Listener address check result.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct LoopbackMeta {
    /// At least one listener exists on the port.
    #[serde(default)]
    pub listening: bool,
    /// Every listener on the port is loopback-only.
    #[serde(default)]
    pub loopback: bool,
    /// At least one listener binds beyond loopback.
    #[serde(default)]
    pub not_loopback: bool,
}

/// Loopback HTTP probe metadata (the body travels on stderr).
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped probe flags, each independently reported.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ProbeMeta {
    /// Script completed.
    #[serde(default)]
    pub ok: bool,
    /// An HTTP response was received.
    #[serde(default)]
    pub reachable: bool,
    /// Whether the service pid was alive at probe time.
    #[serde(default)]
    pub pid_alive: Option<bool>,
    /// HTTP status code.
    #[serde(default)]
    pub status: Option<u16>,
    /// Whether the response body exceeded the cap.
    #[serde(default)]
    pub body_truncated: bool,
    /// Probe duration reported by the script.
    #[serde(default)]
    pub duration_ms: u64,
    /// Probe failure reason.
    #[serde(default)]
    pub error: Option<String>,
}

/// Parse the last non-empty JSON line printed by a fixed script.
pub(crate) fn parse_last_json<T: DeserializeOwned>(stdout: &str) -> Option<T> {
    stdout.lines().rev().find_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            None
        } else {
            serde_json::from_str::<T>(trimmed).ok()
        }
    })
}
