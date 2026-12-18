//! Pure planning helpers for commands run inside a session Pod.
//!
//! The Pod image has no session agent: commands are executed through the Kubernetes `exec`
//! subresource. User argv is never interpolated into a shell; when a work directory is needed a
//! fixed wrapper receives the directory and argv as positional parameters, and long-running
//! services are started/stopped/probed by fixed Python programs that receive every argument as
//! `argv` entries.

use axum::http::StatusCode;

use crate::error::AppError;
use crate::source_archive::{self, PackFile};
use crate::workspace::Tree;

use super::model::{MAX_SESSION_SERVICES, PROBE_BODY_CAP_BYTES, SessionService};

/// The session workspace root inside the Pod.
pub const WORKSPACE_ROOT: &str = "/workspace";
/// Directory holding service pid and log files inside the Pod.
pub const SERVICES_DIR: &str = "/tmp/coding-services";

/// Fixed shell wrapper used only when a command asks for a subdirectory work directory.
pub const CWD_WRAPPER: &str = "cd -- \"$1\" || exit 1; shift; exec \"$@\"";

/// Fixed program that launches one service in a new session and prints `{"ok":..,"pid":..}`.
pub const SERVICE_START_SCRIPT: &str = r#"import json, os, subprocess, sys
workdir, pid_path, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
argv = sys.argv[4:]
if not argv:
    print(json.dumps({"ok": False, "error": "empty command"}))
    sys.exit(2)
os.makedirs(os.path.dirname(pid_path), exist_ok=True)
try:
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(
            argv,
            cwd=workdir,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    with open(pid_path, "w") as handle:
        handle.write(str(proc.pid))
    print(json.dumps({"ok": True, "pid": proc.pid}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)[:300]}))
    sys.exit(1)
"#;

/// Fixed program that stops a service process group and prints a JSON result.
pub const SERVICE_STOP_SCRIPT: &str = r#"import json, os, signal, sys, time
pid_path = sys.argv[1]
try:
    with open(pid_path) as handle:
        pid = int(handle.read().strip())
except Exception:
    print(json.dumps({"ok": True, "stopped": True, "already_gone": True, "forced": False}))
    sys.exit(0)
def alive(p):
    try:
        os.kill(p, 0)
        return True
    except OSError:
        return False
def signal_group(sig):
    try:
        os.killpg(pid, sig)
    except OSError:
        try:
            os.kill(pid, sig)
        except OSError:
            pass
if not alive(pid):
    try:
        os.unlink(pid_path)
    except OSError:
        pass
    print(json.dumps({"ok": True, "stopped": True, "already_gone": True, "forced": False}))
    sys.exit(0)
signal_group(signal.SIGTERM)
deadline = time.time() + 5.0
while time.time() < deadline and alive(pid):
    time.sleep(0.1)
forced = False
if alive(pid):
    forced = True
    signal_group(signal.SIGKILL)
    time.sleep(0.2)
stopped = not alive(pid)
try:
    os.unlink(pid_path)
except OSError:
    pass
print(json.dumps({"ok": stopped, "stopped": stopped, "already_gone": False, "forced": forced}))
if not stopped:
    sys.exit(1)
"#;

/// Fixed program that probes `127.0.0.1:<port><path>` with one HTTP GET and prints JSON.
pub const PROBE_SCRIPT: &str = r#"import http.client, json, os, sys, time
port = int(sys.argv[1])
path = sys.argv[2]
timeout = float(sys.argv[3])
cap = int(sys.argv[4])
pid = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] != "0" else 0
def alive(p):
    if p <= 0:
        return True
    try:
        os.kill(p, 0)
        return True
    except OSError:
        return False
start = time.monotonic()
if not alive(pid):
    print(json.dumps({"ok": True, "reachable": False, "pid_alive": False, "error": "process_exited"}))
    sys.exit(0)
try:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read(cap + 1)
    truncated = len(body) > cap
    body = body[:cap]
    print(json.dumps({
        "ok": True,
        "reachable": True,
        "pid_alive": True,
        "status": resp.status,
        "body": body.decode("utf-8", "replace"),
        "body_truncated": truncated,
        "duration_ms": int((time.monotonic() - start) * 1000),
    }))
except Exception as exc:
    print(json.dumps({
        "ok": True,
        "reachable": False,
        "pid_alive": alive(pid),
        "error": str(exc)[:300],
        "duration_ms": int((time.monotonic() - start) * 1000),
    }))
"#;

/// Build the exact argv sent to the Pod for a user command. With no work directory (or `.`) the
/// allowlisted argv is executed directly; otherwise the fixed wrapper changes into
/// `/workspace/<cwd>` and `exec`s the argv with no shell interpolation.
#[must_use]
pub fn build_exec_argv(argv: &[String], cwd: Option<&str>) -> Vec<String> {
    let Some(relative) = cwd else {
        return argv.to_vec();
    };
    let mut planned = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        CWD_WRAPPER.to_owned(),
        "sh".to_owned(),
        format!("{WORKSPACE_ROOT}/{relative}"),
    ];
    planned.extend(argv.iter().cloned());
    planned
}

/// The pid file path for one service id.
#[must_use]
pub fn service_pid_path(service_id: &str) -> String {
    format!("{SERVICES_DIR}/{service_id}.pid")
}

/// The log file path for one service id.
#[must_use]
pub fn service_log_path(service_id: &str) -> String {
    format!("{SERVICES_DIR}/{service_id}.log")
}

/// The absolute work directory for a normalized relative workdir (`None` = `/workspace`).
#[must_use]
pub fn absolute_workdir(workdir: Option<&str>) -> String {
    match workdir {
        Some(relative) => format!("{WORKSPACE_ROOT}/{relative}"),
        None => WORKSPACE_ROOT.to_owned(),
    }
}

/// The exact argv that starts one service in a new process session and prints its pid as JSON.
#[must_use]
pub fn start_service_argv(service_id: &str, workdir: Option<&str>, argv: &[String]) -> Vec<String> {
    let mut planned = vec![
        "python3".to_owned(),
        "-c".to_owned(),
        SERVICE_START_SCRIPT.to_owned(),
        absolute_workdir(workdir),
        service_pid_path(service_id),
        service_log_path(service_id),
    ];
    planned.extend(argv.iter().cloned());
    planned
}

/// The exact argv that stops a service's process group.
#[must_use]
pub fn stop_service_argv(service_id: &str) -> Vec<String> {
    vec![
        "python3".to_owned(),
        "-c".to_owned(),
        SERVICE_STOP_SCRIPT.to_owned(),
        service_pid_path(service_id),
    ]
}

/// The exact argv that probes one loopback HTTP port inside the Pod.
#[must_use]
pub fn probe_argv(port: u16, path: &str, timeout_seconds: u32, pid: Option<i64>) -> Vec<String> {
    vec![
        "python3".to_owned(),
        "-c".to_owned(),
        PROBE_SCRIPT.to_owned(),
        port.to_string(),
        path.to_owned(),
        timeout_seconds.to_string(),
        PROBE_BODY_CAP_BYTES.to_string(),
        pid.map_or_else(|| "0".to_owned(), |value| value.to_string()),
    ]
}

/// The exact argv that extracts a gzip tar archive of the workspace into `/workspace`.
#[must_use]
pub fn materialize_argv() -> Vec<String> {
    vec![
        "tar".to_owned(),
        "-xzf".to_owned(),
        "-".to_owned(),
        "-C".to_owned(),
        WORKSPACE_ROOT.to_owned(),
    ]
}

/// Pack a validated workspace tree as the gzip tar stream materialized into a new session Pod.
/// An empty tree returns `Ok(None)` — nothing to transfer.
///
/// # Errors
///
/// `AppError::BadRequest` when the tree cannot be packed under the archive caps.
pub fn materialize_archive(tree: &Tree) -> Result<Option<Vec<u8>>, AppError> {
    if tree.is_empty() {
        return Ok(None);
    }
    let files: Vec<PackFile> = tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    source_archive::pack(&files).map(Some).map_err(|error| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "session_materialize_failed",
            format!("workspace could not be packed for the session Pod: {error}"),
        )
    })
}

/// Pick the next unused `svc-N` id for a session's service list.
#[must_use]
pub fn next_service_id(services: &[SessionService]) -> String {
    let mut index = 1u32;
    loop {
        let candidate = format!("svc-{index}");
        if !services.iter().any(|service| service.id == candidate) {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

/// Refuse a new service when the session is full or an active service already holds `port`.
///
/// # Errors
///
/// `session_service_limit` (409) or `session_service_port_in_use` (409).
pub fn validate_service_slot(services: &[SessionService], port: u16) -> Result<(), AppError> {
    let active = services
        .iter()
        .filter(|service| matches!(service.state.as_str(), "starting" | "running"))
        .count();
    if active >= MAX_SESSION_SERVICES {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_service_limit",
            format!("a session may run at most {MAX_SESSION_SERVICES} services at once"),
        ));
    }
    if services.len() >= MAX_SESSION_SERVICES * 4 {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_service_limit",
            format!(
                "a session may record at most {} service entries",
                MAX_SESSION_SERVICES * 4
            ),
        ));
    }
    if let Some(existing) = services.iter().find(|service| {
        service.port == port && matches!(service.state.as_str(), "starting" | "running")
    }) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_service_port_in_use",
            format!(
                "port {port} is already held by service {} ({})",
                existing.id, existing.state
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    #[test]
    fn exec_argv_without_cwd_is_the_argv_verbatim() {
        let argv = vec!["cargo".to_owned(), "test".to_owned()];
        assert_eq!(build_exec_argv(&argv, None), argv);
    }

    #[test]
    fn exec_argv_with_cwd_uses_the_fixed_positional_wrapper() {
        let argv = vec!["cargo".to_owned(), "test".to_owned()];
        let planned = build_exec_argv(&argv, Some("sources/a"));
        assert_eq!(planned[0], "/bin/sh");
        assert_eq!(planned[1], "-c");
        assert!(planned[2].contains("exec \"$@\""));
        assert_eq!(planned[3], "sh");
        assert_eq!(planned[4], "/workspace/sources/a");
        assert_eq!(&planned[5..], &argv[..]);
    }

    #[test]
    fn service_plan_passes_argv_as_positionals_and_uses_safe_paths() {
        let argv = vec![
            "node".to_owned(),
            "server.js".to_owned(),
            "--port".to_owned(),
            "18080".to_owned(),
        ];
        let planned = start_service_argv("svc-1", Some("app"), &argv);
        assert_eq!(planned[0], "python3");
        assert_eq!(planned[1], "-c");
        assert_eq!(planned[3], "/workspace/app");
        assert_eq!(planned[4], "/tmp/coding-services/svc-1.pid");
        assert_eq!(planned[5], "/tmp/coding-services/svc-1.log");
        assert_eq!(&planned[6..], &argv[..]);
        let stop = stop_service_argv("svc-1");
        assert_eq!(stop[3], "/tmp/coding-services/svc-1.pid");
        let probe = probe_argv(18080, "/health", 5, Some(42));
        assert_eq!(probe[3], "18080");
        assert_eq!(probe[4], "/health");
        assert_eq!(probe[5], "5");
        assert_eq!(probe[6], PROBE_BODY_CAP_BYTES.to_string());
        assert_eq!(probe[7], "42");
    }

    #[test]
    fn materialize_archive_packs_a_tree_and_skips_empty() {
        let mut tree = Tree::new();
        assert!(materialize_archive(&tree).unwrap().is_none());
        tree.insert(
            "a.txt".to_owned(),
            TreeFile::regular(b"hello".to_vec(), false),
        );
        let archive = materialize_archive(&tree).unwrap().expect("archive");
        assert_ne!(archive.len(), 0);
        let read = source_archive::read_tree(&archive).expect("read back");
        assert_eq!(read.files.len(), 1);
        assert_eq!(materialize_argv()[0], "tar");
    }

    #[test]
    fn service_ids_are_allocated_without_collisions_and_slots_are_bounded() {
        let make = |id: &str, port: u16, state: &str| SessionService {
            id: id.to_owned(),
            name: None,
            argv: vec!["node".to_owned(), "server.js".to_owned()],
            port,
            workdir: None,
            state: state.to_owned(),
            pid: None,
            started_at: None,
            ended_at: None,
            exit_code: None,
            max_lifetime_seconds: 3600,
            failure_reason: None,
        };
        let services = vec![make("svc-1", 18080, "running")];
        assert_eq!(next_service_id(&services), "svc-2");
        assert!(validate_service_slot(&services, 18081).is_ok());
        assert!(validate_service_slot(&services, 18080).is_err());
        assert!(validate_service_slot(&services, 18080).is_err());
        let stopped = vec![make("svc-1", 18080, "stopped")];
        assert!(validate_service_slot(&stopped, 18080).is_ok());
        let full: Vec<SessionService> = (0..MAX_SESSION_SERVICES)
            .map(|index| {
                make(
                    &format!("svc-{}", index + 1),
                    18080 + u16::try_from(index).unwrap_or(0),
                    "running",
                )
            })
            .collect();
        assert!(validate_service_slot(&full, 20000).is_err());
    }
}
