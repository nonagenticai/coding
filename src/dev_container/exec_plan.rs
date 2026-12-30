//! Pure planning and validation for dev-container commands, background commands and services.
//!
//! Nothing here touches Kubernetes or Postgres. The exact scripts sent through the Kubernetes
//! exec subresource are fixed strings; every user value (command, argv, cwd, env, port, path)
//! travels as a separate positional argument, never interpolated into a shell string except for
//! the explicit shell-command mode (`/bin/bash -lc <command>`), which is the documented terminal
//! replacement inside the isolated dev container.
//!
//! Foreground commands run under a bash supervisor that starts the child in its own process
//! group, enforces the timeout, writes bounded logs to files under `/tmp/coding-dev/runs/<id>/`,
//! and prints one JSON result line. Background commands and services run the same supervisor
//! detached in `bg` mode; their logs stay readable after exit and their process group is stopped
//! by the stop script or by Pod deletion. Captured output is returned as the tail of each stream
//! (32 KiB stdout / 16 KiB stderr) with `truncated` flags.

#![allow(clippy::module_name_repetitions, clippy::similar_names)] // reason: the contract names these limits after the dev-env surface.

use std::collections::BTreeMap;

use axum::http::StatusCode;

use crate::error::AppError;
use crate::routes::dev_containers::ExecServicesRequest;
use crate::sandbox::DEV_CONTAINER_WORKSPACE_ROOT;

/// Schema id of the dev-container command result document.
pub const DEV_EXEC_CONTRACT: &str = "coding.dev_exec/1";
/// Writable runtime directory inside the dev container (under the bounded `/tmp` scratch volume).
pub const RUNTIME_ROOT: &str = "/tmp/coding-dev";
/// Directory holding one run (pid/log/result files) per foreground exec, background command or
/// service.
pub const RUNS_DIR: &str = "/tmp/coding-dev/runs";
/// Default foreground exec timeout in seconds.
pub const DEFAULT_EXEC_TIMEOUT_SECONDS: u32 = 120;
/// Largest foreground exec timeout in seconds.
pub const MAX_EXEC_TIMEOUT_SECONDS: u32 = 86_400;
/// Bounded stdout tail returned for one exec (32 KiB).
pub const MAX_EXEC_STDOUT_BYTES: usize = 32 * 1024;
/// Bounded stderr tail returned for one exec (16 KiB).
pub const MAX_EXEC_STDERR_BYTES: usize = 16 * 1024;
/// Most bounded env additions one request may carry.
pub const MAX_EXEC_ENV_ENTRIES: usize = 32;
/// Longest env addition name, in bytes.
pub const MAX_EXEC_ENV_NAME_BYTES: usize = 128;
/// Longest env addition value, in bytes.
pub const MAX_EXEC_ENV_VALUE_BYTES: usize = 4096;
/// Longest shell command string, in bytes.
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;
/// Most argv items one direct argv may carry.
pub const MAX_ARGV_ITEMS: usize = 64;
/// Longest single argv item, in bytes.
pub const MAX_ARGV_ITEM_BYTES: usize = 1024;
/// Longest caller-supplied execution id, in bytes.
pub const MAX_EXEC_ID_BYTES: usize = 64;
/// Default bounded log tail in bytes.
pub const DEFAULT_LOG_TAIL_BYTES: u32 = 32 * 1024;
/// Largest bounded log tail in bytes.
pub const MAX_LOG_TAIL_BYTES: u32 = 64 * 1024;
/// Most background command records one dev container keeps.
pub const MAX_DEV_COMMANDS: usize = 32;
/// Most custom services one resolved spec may start.
pub const MAX_DEV_SERVICES: usize = crate::dev_env::MAX_SERVICES;
/// Default readiness timeout for a started service, in seconds.
pub const DEFAULT_READY_TIMEOUT_SECONDS: u32 = 30;
/// Largest readiness timeout for a started service, in seconds.
pub const MAX_READY_TIMEOUT_SECONDS: u32 = 120;
/// Default service lifetime ceiling, in seconds.
pub const DEFAULT_SERVICE_MAX_LIFETIME_SECONDS: u32 = 3600;
/// Largest service lifetime ceiling, in seconds.
pub const MAX_SERVICE_MAX_LIFETIME_SECONDS: u32 = 14_400;
/// Largest probe response body returned, in bytes.
pub const PROBE_BODY_CAP_BYTES: usize = 8 * 1024;
/// Default probe timeout, in seconds.
pub const DEFAULT_PROBE_TIMEOUT_SECONDS: u32 = 10;
/// Largest probe timeout, in seconds.
pub const MAX_PROBE_TIMEOUT_SECONDS: u32 = 60;
/// Longest probe path, in bytes.
pub const MAX_PROBE_PATH_BYTES: usize = 512;
/// Smallest accepted loopback service port.
pub const MIN_PORT: u16 = 1024;
/// Largest accepted loopback service port.
pub const MAX_PORT: u16 = 65_535;
/// Reserved port that may never be used by a dev-container service or probe.
pub const FORBIDDEN_PORT: u16 = 8000;
/// Port of the built-in throwaway PostgreSQL 19 service.
pub const POSTGRES_PORT: u16 = 5432;
/// Port of the built-in throwaway Redis service.
pub const REDIS_PORT: u16 = 6379;
/// DSN exported to the commanding child only for the built-in PostgreSQL 19 service.
pub const POSTGRES_DSN: &str = "postgres://postgres:postgres@127.0.0.1:5432/postgres";
/// DSN exported to the commanding child only for the built-in Redis service.
pub const REDIS_DSN: &str = "redis://127.0.0.1:6379/";
/// Extra seconds the client waits beyond a command's own timeout for the supervisor to finish.
pub const EXEC_TIMEOUT_GRACE_SECONDS: u64 = 30;
/// Stdout cap for the supervisor's own JSON result line.
pub const SUPERVISOR_STDOUT_CAP: usize = 128 * 1024;
/// Stderr cap for the supervisor's own diagnostics.
pub const SUPERVISOR_STDERR_CAP: usize = 16 * 1024;
/// Timeout for the log-tail follow-up exec.
pub const COLLECT_TIMEOUT_SECONDS: u64 = 30;
/// Timeout for a cancel/stop script (waits up to 5 s before SIGKILL).
pub const STOP_TIMEOUT_SECONDS: u64 = 20;
/// Timeout for a service start script.
pub const SERVICE_START_TIMEOUT_SECONDS: u64 = 30;
/// Timeout for the built-in PostgreSQL/Redis start scripts (initdb + readiness).
pub const BUILTIN_START_TIMEOUT_SECONDS: u64 = 90;
/// Timeout for a status refresh script.
pub const STATUS_TIMEOUT_SECONDS: u64 = 10;
/// Interval between readiness polls while starting a service.
pub const READY_POLL_INTERVAL_MS: u64 = 250;

/// Fixed bash supervisor run by the Kubernetes exec subresource for one foreground command or a
/// detached background command/service.
///
/// Arguments after the script: `mode run_dir timeout_ms workdir env_count KEY=VALUE... -- argv...`
/// where `mode` is `fg` or `bg`. It exports the bounded env additions in its own process only,
/// changes into `workdir`, starts the child in a fresh process group (`set -m`), enforces the
/// timeout, kills the process group on timeout/cancel, writes logs and `result.json`, and prints
/// the JSON result line in `fg` mode.
pub const RUNNER_SCRIPT: &str = r#"#!/bin/bash
set -m
mode="$1"; shift
run_dir="$1"; shift
timeout_ms="$1"; shift
workdir="$1"; shift
env_count="$1"; shift
i=0
while [ "$i" -lt "$env_count" ]; do
  export "$1"
  shift
  i=$((i + 1))
done
if [ "$1" = "--" ]; then shift; fi
mkdir -p "$run_dir"
if [ "$mode" = "bg" ]; then
  out_log="$run_dir/output.log"
  err_log="$run_dir/output.log"
else
  out_log="$run_dir/stdout.log"
  err_log="$run_dir/stderr.log"
fi
pid_file="$run_dir/pid"
cancel_file="$run_dir/cancelled"
done_file="$run_dir/done"
result_file="$run_dir/result.json"
rm -f "$cancel_file" "$done_file" "$pid_file" "$result_file" "$result_file.tmp"
: > "$out_log"
[ "$out_log" = "$err_log" ] || : > "$err_log"
start_epoch=$(date +%s)
write_result() {
  local status="$1" ec="$2" sig="$3" to="$4" ca="$5" err="$6" ob="$7" eb="$8" end_epoch="$9"
  local json
  json="{\"status\":\"$status\",\"exit_code\":${ec:-null},\"signal\":${sig:-null},\"timed_out\":$to,\"cancelled\":$ca,\"stdout_bytes\":${ob:-0},\"stderr_bytes\":${eb:-0},\"started_epoch\":$start_epoch,\"ended_epoch\":$end_epoch"
  if [ -n "$err" ]; then
    json="$json,\"error\":\"$err\""
  fi
  json="$json}"
  printf '%s\n' "$json" > "$result_file.tmp"
  mv "$result_file.tmp" "$result_file"
  : > "$done_file"
  if [ "$mode" = "fg" ]; then printf '%s\n' "$json"; fi
}
if ! cd -- "$workdir" >/dev/null 2>"$err_log"; then
  write_result failed null null false false cwd_unavailable 0 0 "$(date +%s)"
  exit 0
fi
if [ "$out_log" = "$err_log" ]; then
  "$@" >>"$out_log" 2>&1 </dev/null &
else
  "$@" >"$out_log" 2>"$err_log" </dev/null &
fi
child=$!
echo "$child" > "$pid_file"
timed_out=0
cancelled=0
terminated=0
ticks=0
if [ "$timeout_ms" -gt 0 ]; then
  timeout_ticks=$(( (timeout_ms + 99) / 100 ))
else
  timeout_ticks=0
fi
while kill -0 "$child" 2>/dev/null; do
  if [ -f "$cancel_file" ]; then cancelled=1; terminated=1; break; fi
  if [ "$timeout_ticks" -gt 0 ] && [ "$ticks" -ge "$timeout_ticks" ]; then timed_out=1; terminated=1; break; fi
  sleep 0.1
  ticks=$((ticks + 1))
done
if [ "$terminated" -eq 1 ]; then
  kill -TERM -- "-$child" 2>/dev/null || kill -TERM "$child" 2>/dev/null || true
  grace=0
  while kill -0 "$child" 2>/dev/null && [ "$grace" -lt 20 ]; do
    sleep 0.1
    grace=$((grace + 1))
  done
  if kill -0 "$child" 2>/dev/null || kill -0 -- "-$child" 2>/dev/null; then
    kill -KILL -- "-$child" 2>/dev/null || kill -KILL "$child" 2>/dev/null || true
  fi
fi
wait "$child" 2>/dev/null
status=$?
if [ -f "$cancel_file" ] && [ "$timed_out" -eq 0 ]; then cancelled=1; fi
if kill -0 -- "-$child" 2>/dev/null; then
  kill -TERM -- "-$child" 2>/dev/null || true
  sleep 0.1
  kill -KILL -- "-$child" 2>/dev/null || true
fi
ec_val=""
sig_val=""
if [ "$status" -gt 128 ]; then
  num=$((status - 128))
  sig=$(kill -l "$num" 2>/dev/null || true)
  case "$sig" in
    ""|*[!A-Za-z0-9]*) sig_val="SIG$num" ;;
    *) sig_val="SIG$sig" ;;
  esac
else
  ec_val="$status"
fi
ob=$(wc -c < "$out_log" 2>/dev/null | tr -d ' ')
eb=$(wc -c < "$err_log" 2>/dev/null | tr -d ' ')
[ -n "$ec_val" ] && ec_json="$ec_val" || ec_json="null"
[ -n "$sig_val" ] && sig_json="\"$sig_val\"" || sig_json="null"
[ "$timed_out" -eq 1 ] && to_json="true" || to_json="false"
[ "$cancelled" -eq 1 ] && ca_json="true" || ca_json="false"
write_result done "$ec_json" "$sig_json" "$to_json" "$ca_json" "" "${ob:-0}" "${eb:-0}" "$(date +%s)"
exit 0
"#;

/// Fixed bash start script that spawns the runner detached in `bg` mode and reports the child
/// process id once the runner has written its pid file.
pub const START_BACKGROUND_SCRIPT: &str = r#"#!/bin/bash
runner="$1"; shift
run_dir="$1"
mkdir -p "$run_dir"
: > "$run_dir/output.log"
rm -f "$run_dir/pid" "$run_dir/done" "$run_dir/cancelled" "$run_dir/result.json" "$run_dir/result.json.tmp"
if command -v setsid >/dev/null 2>&1; then
  setsid /bin/bash -c "$runner" coding-dev-runner bg "$@" >>"$run_dir/driver.log" 2>&1 </dev/null &
else
  set -m
  nohup /bin/bash -c "$runner" coding-dev-runner bg "$@" >>"$run_dir/driver.log" 2>&1 </dev/null &
fi
driver=$!
i=0
while [ "$i" -lt 60 ]; do
  [ -s "$run_dir/pid" ] && break
  [ -f "$run_dir/done" ] && break
  sleep 0.05
  i=$((i + 1))
done
if [ -s "$run_dir/pid" ]; then
  pid=$(cat "$run_dir/pid")
  printf '{"ok":true,"pid":%s}\n' "$pid"
else
  kill -TERM "$driver" 2>/dev/null || true
  err="start_failed"
  if [ -f "$run_dir/result.json" ]; then
    case "$(cat "$run_dir/result.json" 2>/dev/null)" in
      *cwd_unavailable*) err="cwd_unavailable" ;;
    esac
  fi
  printf '{"ok":false,"error":"%s"}\n' "$err"
fi
"#;

/// Bash function `group_alive <pgid>`, shared by the stop and status scripts.
macro_rules! group_alive {
    () => {
        r#"# Sets `state` and `group` from one stat file: `gone` if it vanished, `?` if it says nothing usable.
read_stat() {
  local line="" fields
  state="?"
  group=""
  IFS= read -r -d '' line 2>/dev/null <"$1"
  if [ -z "$line" ]; then
    [ -e "$1" ] || state=gone
    return
  fi
  fields=(${line##*) })
  case "${fields[2]}" in ""|*[!0-9]*) return ;; esac
  case "${fields[0]}" in [A-Za-z]) state="${fields[0]}"; group="${fields[2]}" ;; esac
}
# A zombie still answers `kill -0`; it is gone all the same, and stays when PID 1 does not reap it.
# The stat of a process shows its main thread only, so every other thread must be dead too. In doubt
# the group is alive.
group_alive() {
  kill -0 -- "-$1" 2>/dev/null || kill -0 "$1" 2>/dev/null || return 1
  [ -r /proc/self/stat ] || return 0
  local state group process thread zombies=""
  for process in /proc/[0-9]*; do
    read_stat "$process/stat"
    case "$state" in gone) continue ;; "?") return 0 ;; esac
    [ "$group" = "$1" ] || [ "$process" = "/proc/$1" ] || continue
    case "$state" in Z|X) ;; *) return 0 ;; esac
    for thread in "$process"/task/*/stat; do
      read_stat "$thread"
      case "$state" in
        Z|X) ;;
        gone) [ -e "$process/stat" ] && return 0 ;;
        *) return 0 ;;
      esac
    done
    zombies=1
  done
  [ -z "$zombies" ] || return 1
  kill -0 -- "-$1" 2>/dev/null || kill -0 "$1" 2>/dev/null
}
"#
    };
}

/// Fixed bash script that stops a process group: writes the cancel marker, sends `TERM` to the
/// group and escalates to `KILL` after five seconds. Prints one JSON line.
pub const STOP_SCRIPT: &str = concat!(
    "#!/bin/bash\n",
    group_alive!(),
    r#"run_dir="$1"
if [ ! -d "$run_dir" ]; then
  printf '{"ok":true,"cancelled":false,"stopped":false,"already_gone":true,"forced":false,"process_group_gone":true,"reason":"not_found"}\n'
  exit 0
fi
if [ -f "$run_dir/done" ]; then
  printf '{"ok":true,"cancelled":false,"stopped":true,"already_gone":true,"forced":false,"process_group_gone":true,"reason":"already_finished"}\n'
  exit 0
fi
: > "$run_dir/cancelled"
i=0
while [ ! -s "$run_dir/pid" ] && [ ! -f "$run_dir/done" ] && [ "$i" -lt 20 ]; do
  sleep 0.05
  i=$((i + 1))
done
if [ -f "$run_dir/done" ]; then
  printf '{"ok":true,"cancelled":false,"stopped":true,"already_gone":true,"forced":false,"process_group_gone":true,"reason":"already_finished"}\n'
  exit 0
fi
pid=$(cat "$run_dir/pid" 2>/dev/null || true)
if [ -z "$pid" ]; then
  printf '{"ok":true,"cancelled":false,"stopped":false,"already_gone":true,"forced":false,"process_group_gone":true,"reason":"not_started"}\n'
  exit 0
fi
kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
forced=false
i=0
while [ "$i" -lt 50 ]; do
  if ! group_alive "$pid"; then break; fi
  sleep 0.1
  i=$((i + 1))
done
if group_alive "$pid"; then
  forced=true
  kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
  i=0
  while [ "$i" -lt 10 ]; do
    sleep 0.1
    if ! group_alive "$pid"; then break; fi
    i=$((i + 1))
  done
fi
gone=true
if group_alive "$pid"; then gone=false; fi
printf '{"ok":true,"cancelled":true,"stopped":%s,"already_gone":false,"forced":%s,"process_group_gone":%s,"reason":null}\n' "$gone" "$forced" "$gone"
"#
);

/// Fixed bash script that reports one run's current state or completed result JSON.
pub const STATUS_SCRIPT: &str = concat!(
    "#!/bin/bash\n",
    group_alive!(),
    r#"run_dir="$1"
if [ -f "$run_dir/result.json" ]; then
  cat "$run_dir/result.json"
  exit 0
fi
pid=$(cat "$run_dir/pid" 2>/dev/null || true)
if [ -n "$pid" ]; then
  if group_alive "$pid"; then
    printf '{"status":"running","pid":%s}\n' "$pid"
    exit 0
  fi
fi
if [ -f "$run_dir/done" ]; then
  cat "$run_dir/result.json" 2>/dev/null || printf '{"status":"done"}\n'
  exit 0
fi
printf '{"status":"exited"}\n'
"#
);

/// Fixed bash script that streams the tail of a completed foreground run's stdout and stderr on
/// the exec stdout/stderr channels respectively (at most `cap + 1` bytes each).
pub const COLLECT_SCRIPT: &str = r#"#!/bin/bash
out="$1"; outcap="$2"; err="$3"; errcap="$4"
( tail -c "$((outcap + 1))" "$out" ) &
( tail -c "$((errcap + 1))" "$err" >&2 ) &
wait
rm -rf "$(dirname "$out")"
"#;

/// Fixed bash script that prints the last `cap + 1` bytes of a log on stdout and its total byte
/// size on stderr.
pub const LOG_TAIL_SCRIPT: &str = r#"#!/bin/bash
log="$1"; cap="$2"
if [ ! -f "$log" ]; then
  printf '0' >&2
  exit 0
fi
size=$(wc -c < "$log" | tr -d ' ')
printf '%s' "$size" >&2
tail -c "$((cap + 1))" "$log"
"#;

/// Fixed bash script that performs one bounded HTTP GET against `127.0.0.1:<port><path>`.
/// Metadata JSON is printed on stdout; the bounded response body is written raw to stderr.
pub const PROBE_SCRIPT: &str = r#"#!/bin/bash
port="$1"
path="$2"
timeout="$3"
cap="$4"
pid="${5:-0}"
alive() {
  [ "$1" = "0" ] && return 0
  kill -0 "$1" 2>/dev/null
}
if [ "$pid" != "0" ] && ! alive "$pid"; then
  printf '{"ok":true,"reachable":false,"pid_alive":false,"error":"process_exited"}\n'
  exit 0
fi
if ! { exec 3<>"/dev/tcp/127.0.0.1/$port"; } 2>/dev/null; then
  printf '{"ok":true,"reachable":false,"pid_alive":true,"error":"connection_refused"}\n'
  exit 0
fi
base="${TMPDIR:-/tmp}/coding-probe-$$-$RANDOM"
raw="$base.raw"
bodyf="$base.body"
printf 'GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' "$path" >&3
( head -c $((cap + 8192)) <&3 > "$raw" ) &
reader=$!
( sleep "$timeout"; kill -TERM "$reader" 2>/dev/null ) &
watchdog=$!
wait "$reader" 2>/dev/null
kill -TERM "$watchdog" 2>/dev/null
wait "$watchdog" 2>/dev/null
exec 3>&-
if [ ! -s "$raw" ]; then
  rm -f "$raw"
  printf '{"ok":true,"reachable":false,"pid_alive":true,"error":"empty_response"}\n'
  exit 0
fi
status=""
header_done=0
offset=0
while IFS= read -r line || [ -n "$line" ]; do
  if [ -z "$status" ]; then
    case "$line" in
      HTTP/*)
        rest="${line#HTTP/* }"
        status="${rest%% *}"
        status="${status%$'\r'}"
        ;;
    esac
  fi
  len=${#line}
  offset=$((offset + len + 1))
  stripped="${line%$'\r'}"
  if [ "$stripped" = "" ]; then
    header_done=1
    break
  fi
done < "$raw"
if [ "$header_done" -ne 1 ] || [ -z "$status" ]; then
  if [ -z "$status" ]; then
    rm -f "$raw"
    printf '{"ok":true,"reachable":false,"pid_alive":true,"error":"bad_response"}\n'
    exit 0
  fi
fi
dd if="$raw" bs=1 skip="$offset" 2>/dev/null | head -c $((cap + 1)) > "$bodyf"
size=$(wc -c < "$bodyf" 2>/dev/null | tr -d ' ')
truncated=false
if [ "${size:-0}" -gt "$cap" ]; then
  truncated=true
  head -c "$cap" "$bodyf" >&2
else
  cat "$bodyf" >&2
fi
rm -f "$raw" "$bodyf"
printf '{"ok":true,"reachable":true,"pid_alive":true,"status":%s,"body_truncated":%s,"duration_ms":0}\n' "${status:-null}" "$truncated"
"#;

/// Fixed bash script that inspects listeners on a port and reports whether any of them binds
/// beyond loopback. Reads `/proc/net/tcp` (Linux), `ss -ltnH` when available, else `netstat`.
pub const LOOPBACK_SCRIPT: &str = r#"#!/bin/bash
port="$1"
hexport=$(printf '%04X' "$port")
found=0
bad=0
mark_line() {
  local local_addr="$1"
  local portpart="${local_addr##*[.:]}"
  local addr="${local_addr%[.:]*}"
  [ "$portpart" = "$port" ] || return 0
  found=1
  case "$addr" in
    127.*|::1|"[::1]"|localhost|::ffff:127.*) ;;
    *) bad=1 ;;
  esac
}
if [ -r /proc/net/tcp ]; then
  while read -r _sl local_addr _rem state _rest; do
    [ "$state" = "0A" ] || continue
    addr="${local_addr%%:*}"
    phex="${local_addr##*:}"
    [ "$phex" = "$hexport" ] || continue
    found=1
    case "$addr" in
      *7F) ;;
      *) bad=1 ;;
    esac
  done < /proc/net/tcp
  if [ -r /proc/net/tcp6 ]; then
    while read -r _sl local_addr _rem state _rest; do
      [ "$state" = "0A" ] || continue
      addr="${local_addr%%:*}"
      phex="${local_addr##*:}"
      [ "$phex" = "$hexport" ] || continue
      found=1
      case "$addr" in
        00000000000000000000000001000000) ;;
        *) bad=1 ;;
      esac
    done < /proc/net/tcp6
  fi
elif command -v netstat >/dev/null 2>&1; then
  while read -r _proto _recvq _sendq local_addr _foreign state _rest; do
    [ "$state" = "LISTEN" ] || continue
    mark_line "$local_addr"
  done < <(netstat -an -p tcp 2>/dev/null)
fi
if [ "$bad" -eq 1 ]; then loop=false; else loop=true; fi
if [ "$found" -eq 0 ]; then lsn=false; else lsn=true; fi
printf '{"ok":true,"listening":%s,"loopback":%s,"not_loopback":%s}\n' "$lsn" "$loop" "$([ "$bad" -eq 1 ] && echo true || echo false)"
"#;

/// Fixed bash script that starts a throwaway PostgreSQL 19 server on `127.0.0.1:<port>`
/// (binaries from `CODING_PG_BIN_DIR` or `/usr/lib/postgresql/19/bin`). Prints one JSON line.
pub const POSTGRES_START_SCRIPT: &str = r#"#!/bin/bash
# coding-dev-builtin:postgres
set -m
run_dir="$1"
port="${2:-5432}"
mkdir -p "$run_dir"
log="$run_dir/output.log"
pid_file="$run_dir/pid"
: > "$log"
rm -f "$pid_file"
bin="${CODING_PG_BIN_DIR:-/usr/lib/postgresql/19/bin}"
if [ ! -x "$bin/initdb" ]; then
  printf '{"ok":false,"error":"postgres_19_binaries_missing"}\n'
  exit 0
fi
data="$run_dir/pgdata"
sock="$run_dir/sock"
mkdir -p "$sock"
if [ ! -f "$data/PG_VERSION" ]; then
  "$bin/initdb" -D "$data" -A trust -U postgres --no-locale -E UTF8 >>"$log" 2>&1
  if [ $? -ne 0 ]; then
    printf '{"ok":false,"error":"postgres_initdb_failed"}\n'
    exit 0
  fi
fi
"$bin/postgres" -D "$data" -h 127.0.0.1 -p "$port" -k "$sock" \
  -c fsync=off -c synchronous_commit=off -c full_page_writes=off >>"$log" 2>&1 </dev/null &
child=$!
echo "$child" > "$pid_file"
ready=0
i=0
while [ "$i" -lt 600 ]; do
  if ! kill -0 "$child" 2>/dev/null; then break; fi
  if { exec 3<>"/dev/tcp/127.0.0.1/$port"; } 2>/dev/null; then
    exec 3>&-
    ready=1
    break
  fi
  sleep 0.1
  i=$((i + 1))
done
if [ "$ready" -eq 1 ]; then
  printf '{"ok":true,"pid":%s,"port":%s,"version":"19"}\n' "$child" "$port"
else
  kill -TERM -- "-$child" 2>/dev/null || kill -TERM "$child" 2>/dev/null || true
  printf '{"ok":false,"error":"postgres_not_ready","pid":%s}\n' "$child"
fi
"#;

/// Fixed bash script that starts a throwaway Redis server on `127.0.0.1:<port>` with no
/// persistence. Prints one JSON line.
pub const REDIS_START_SCRIPT: &str = r#"#!/bin/bash
# coding-dev-builtin:redis
set -m
run_dir="$1"
port="${2:-6379}"
mkdir -p "$run_dir"
log="$run_dir/output.log"
pid_file="$run_dir/pid"
: > "$log"
rm -f "$pid_file"
if ! command -v redis-server >/dev/null 2>&1; then
  printf '{"ok":false,"error":"redis_server_missing"}\n'
  exit 0
fi
redis-server --bind 127.0.0.1 --port "$port" --save "" --appendonly no --daemonize no >>"$log" 2>&1 </dev/null &
child=$!
echo "$child" > "$pid_file"
ready=0
i=0
while [ "$i" -lt 300 ]; do
  if ! kill -0 "$child" 2>/dev/null; then break; fi
  if { exec 3<>"/dev/tcp/127.0.0.1/$port"; } 2>/dev/null; then
    exec 3>&-
    ready=1
    break
  fi
  sleep 0.1
  i=$((i + 1))
done
if [ "$ready" -eq 1 ]; then
  printf '{"ok":true,"pid":%s,"port":%s}\n' "$child" "$port"
else
  kill -TERM -- "-$child" 2>/dev/null || kill -TERM "$child" 2>/dev/null || true
  printf '{"ok":false,"error":"redis_not_ready","pid":%s}\n' "$child"
fi
"#;

/// The validated command shape shared by foreground exec and background commands.
#[derive(Debug, Clone)]
pub struct ValidatedCommand {
    /// `shell` or `argv`.
    pub mode: &'static str,
    /// Shell command string in `shell` mode.
    pub command: Option<String>,
    /// Direct argv in `argv` mode.
    pub argv: Vec<String>,
    /// The exact argv executed in the container (`/bin/bash -lc <command>` or the direct argv).
    pub command_argv: Vec<String>,
    /// Normalized workspace-relative cwd (`None` means the container workdir).
    pub cwd: Option<String>,
    /// Bounded non-secret env additions.
    pub env: Vec<(String, String)>,
    /// Requested built-in services (`postgres`, `redis`).
    pub services: Vec<&'static str>,
}

/// Validated foreground exec request.
#[derive(Debug, Clone)]
pub struct ValidatedExec {
    /// Command shape.
    pub command: ValidatedCommand,
    /// Effective timeout in seconds.
    pub timeout_seconds: u32,
    /// Execution id used for cancellation and the run directory.
    pub exec_id: String,
}

fn invalid_field(
    code: &'static str,
    field: impl Into<String>,
    message: impl Into<String>,
) -> AppError {
    let field = field.into();
    let message = message.into();
    AppError::coded(StatusCode::BAD_REQUEST, code, format!("{field}: {message}"))
        .with_details(serde_json::json!({ "field": field }))
}

/// Validate an optional caller-supplied execution id (`[A-Za-z0-9._-]{1,64}`, not `.`/`..`).
///
/// # Errors
///
/// `dev_exec_id_invalid` (400) naming `exec_id`.
pub fn validate_exec_id(exec_id: Option<&str>) -> Result<String, AppError> {
    match exec_id {
        Some(raw) => validate_tracked_id(raw, "exec_id", "dev_exec_id_invalid"),
        None => Ok(generate_exec_id()),
    }
}

fn validate_tracked_id(raw: &str, field: &str, code: &'static str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && trimmed.len() <= MAX_EXEC_ID_BYTES
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Ok(trimmed.to_owned())
    } else {
        Err(invalid_field(
            code,
            field,
            format!(
                "must be 1..={MAX_EXEC_ID_BYTES} characters of [A-Za-z0-9._-], not '.' or '..'"
            ),
        ))
    }
}

fn generate_exec_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("run-{nanos:x}-{seq:x}")
}

/// Validate a direct argv: 1..=64 non-empty items of at most 1024 bytes without NUL.
///
/// # Errors
///
/// `dev_exec_argv_invalid` (400) naming `argv` (or `argv[i]`).
pub fn validate_argv(argv: &[String]) -> Result<(), AppError> {
    if argv.is_empty() {
        return Err(invalid_field(
            "dev_exec_argv_invalid",
            "argv",
            "argv must contain at least one program",
        ));
    }
    if argv.len() > MAX_ARGV_ITEMS {
        return Err(invalid_field(
            "dev_exec_argv_invalid",
            "argv",
            format!("argv must have at most {MAX_ARGV_ITEMS} items"),
        ));
    }
    for (index, item) in argv.iter().enumerate() {
        if item.is_empty() || item.len() > MAX_ARGV_ITEM_BYTES || item.contains('\0') {
            return Err(invalid_field(
                "dev_exec_argv_invalid",
                format!("argv[{index}]"),
                format!("argv item must be 1..={MAX_ARGV_ITEM_BYTES} bytes without NUL"),
            ));
        }
    }
    Ok(())
}

/// Validate the optional relative `cwd` inside the workspace.
///
/// # Errors
///
/// `dev_exec_cwd_invalid` (400) naming `cwd` when it is absolute, escapes the workspace or is
/// malformed.
pub fn validate_cwd(cwd: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = cwd.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw == "." {
        return Ok(None);
    }
    crate::runner::command::validate_cwd(raw)
        .map_err(|message| invalid_field("dev_exec_cwd_invalid", "cwd", message))?;
    Ok(Some(raw.to_owned()))
}

/// Validate the bounded timeout (default 120 s, 1..=86400).
///
/// # Errors
///
/// `dev_exec_timeout_invalid` (400) naming `timeout_seconds`.
pub fn validate_exec_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_EXEC_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_EXEC_TIMEOUT_SECONDS {
        return Err(invalid_field(
            "dev_exec_timeout_invalid",
            "timeout_seconds",
            format!("timeout_seconds must be between 1 and {MAX_EXEC_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("TOKEN")
        || upper.contains("CREDENTIAL")
        || upper.contains("PASSPHRASE")
    {
        return true;
    }
    upper.split('_').any(|segment| {
        matches!(
            segment,
            "KEY" | "APIKEY" | "PRIVATE" | "AUTH" | "AUTHORIZATION" | "COOKIE"
        )
    })
}

fn validate_env_name(name: &str, field: &str) -> Result<(), AppError> {
    let mut bytes = name.bytes();
    let first = bytes.next().unwrap_or(0);
    let syntax_ok = !name.is_empty()
        && name.len() <= MAX_EXEC_ENV_NAME_BYTES
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !syntax_ok {
        return Err(invalid_field(
            "dev_exec_env_invalid",
            field,
            format!(
                "env name must match [A-Za-z_][A-Za-z0-9_]* and be at most {MAX_EXEC_ENV_NAME_BYTES} bytes"
            ),
        ));
    }
    if is_secret_env_name(name) {
        return Err(invalid_field(
            "dev_exec_env_invalid",
            field,
            "secret-shaped env names are refused; no secret is injected into the dev container",
        ));
    }
    Ok(())
}

/// Validate bounded non-secret env additions (at most 32 entries, value at most 4096 bytes).
///
/// # Errors
///
/// `dev_exec_env_too_many`/`dev_exec_env_invalid` (400) naming `env` or `env.<name>`.
pub fn validate_env(
    env: Option<&BTreeMap<String, String>>,
) -> Result<Vec<(String, String)>, AppError> {
    let Some(entries) = env else {
        return Ok(Vec::new());
    };
    if entries.len() > MAX_EXEC_ENV_ENTRIES {
        let count = entries.len();
        return Err(invalid_field(
            "dev_exec_env_too_many",
            "env",
            format!("at most {MAX_EXEC_ENV_ENTRIES} env entries ({count} given)"),
        ));
    }
    let mut pairs = Vec::with_capacity(MAX_EXEC_ENV_ENTRIES);
    for (name, value) in entries {
        validate_env_name(name, &format!("env.{name}"))?;
        if value.len() > MAX_EXEC_ENV_VALUE_BYTES || value.contains('\0') {
            return Err(invalid_field(
                "dev_exec_env_invalid",
                format!("env.{name}"),
                format!("env value must be at most {MAX_EXEC_ENV_VALUE_BYTES} bytes without NUL"),
            ));
        }
        pairs.push((name.clone(), value.clone()));
    }
    Ok(pairs)
}

/// Validate an optional service name label (`[A-Za-z0-9._-]{1,64}`, not `.`/`..`).
///
/// # Errors
///
/// `dev_service_name_invalid` (400) naming `name` (or the provided field).
pub fn validate_service_name_value(
    raw: &str,
    field: &str,
    code: &'static str,
) -> Result<String, AppError> {
    validate_tracked_id(raw, field, code)
}

/// Validate a loopback service/probe port: 1024..=65535, never 8000.
///
/// # Errors
///
/// `dev_service_port_invalid`/`dev_service_port_forbidden` (400) naming `port`.
pub fn validate_port(port: u16) -> Result<u16, AppError> {
    if !(MIN_PORT..=MAX_PORT).contains(&port) {
        return Err(invalid_field(
            "dev_service_port_invalid",
            "port",
            format!("port must be between {MIN_PORT} and {MAX_PORT}"),
        ));
    }
    if port == FORBIDDEN_PORT {
        return Err(invalid_field(
            "dev_service_port_forbidden",
            "port",
            format!("port {FORBIDDEN_PORT} is reserved and may never be used"),
        ));
    }
    Ok(port)
}

/// Validate a probe path (default `/`): starts with `/`, at most 512 printable ASCII bytes without
/// whitespace or backslash.
///
/// # Errors
///
/// `dev_service_probe_path_invalid` (400) naming `path`.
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
        Err(invalid_field(
            "dev_service_probe_path_invalid",
            "path",
            format!(
                "path must start with '/' and be 1..={MAX_PROBE_PATH_BYTES} printable ASCII bytes without whitespace or backslash"
            ),
        ))
    }
}

/// Validate a probe timeout (default 10 s, 1..=60).
///
/// # Errors
///
/// `dev_service_timeout_invalid` (400) naming `timeout_seconds`.
pub fn validate_probe_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_PROBE_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_PROBE_TIMEOUT_SECONDS {
        return Err(invalid_field(
            "dev_service_timeout_invalid",
            "timeout_seconds",
            format!("timeout_seconds must be between 1 and {MAX_PROBE_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

/// Validate a service readiness timeout (default 30 s, 1..=120).
///
/// # Errors
///
/// `dev_service_timeout_invalid` (400) naming `ready_timeout_seconds`.
pub fn validate_ready_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_READY_TIMEOUT_SECONDS);
    };
    if seconds == 0 || seconds > MAX_READY_TIMEOUT_SECONDS {
        return Err(invalid_field(
            "dev_service_timeout_invalid",
            "ready_timeout_seconds",
            format!("ready_timeout_seconds must be between 1 and {MAX_READY_TIMEOUT_SECONDS}"),
        ));
    }
    Ok(seconds)
}

/// Validate a service lifetime ceiling (default 3600 s, 1..=14400).
///
/// # Errors
///
/// `dev_service_timeout_invalid` (400) naming `max_lifetime_seconds`.
pub fn validate_service_lifetime(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_SERVICE_MAX_LIFETIME_SECONDS);
    };
    if seconds == 0 || seconds > MAX_SERVICE_MAX_LIFETIME_SECONDS {
        return Err(invalid_field(
            "dev_service_timeout_invalid",
            "max_lifetime_seconds",
            format!(
                "max_lifetime_seconds must be between 1 and {MAX_SERVICE_MAX_LIFETIME_SECONDS}"
            ),
        ));
    }
    Ok(seconds)
}

/// Validate a bounded log tail size (default 32768, 1..=65536).
///
/// # Errors
///
/// `dev_log_tail_invalid` (400) naming `tail_bytes`.
pub fn validate_log_tail(tail_bytes: Option<u32>) -> Result<u32, AppError> {
    let Some(bytes) = tail_bytes else {
        return Ok(DEFAULT_LOG_TAIL_BYTES);
    };
    if bytes == 0 || bytes > MAX_LOG_TAIL_BYTES {
        return Err(invalid_field(
            "dev_log_tail_invalid",
            "tail_bytes",
            format!("tail_bytes must be between 1 and {MAX_LOG_TAIL_BYTES}"),
        ));
    }
    Ok(bytes)
}

/// Summarize the built-in service selection as ordered service names.
#[must_use]
pub fn validate_services(services: Option<&ExecServicesRequest>) -> Vec<&'static str> {
    let Some(services) = services else {
        return Vec::new();
    };
    let mut names = Vec::new();
    if services.postgres {
        names.push("postgres");
    }
    if services.redis {
        names.push("redis");
    }
    names
}

/// Validate one command shape (shell string or direct argv) plus cwd/env/services.
///
/// # Errors
///
/// `dev_exec_command_invalid`/`dev_exec_argv_invalid`/`dev_exec_cwd_invalid`/
/// `dev_exec_env_too_many`/`dev_exec_env_invalid` (400) naming the offending field.
pub fn validate_command(
    command: Option<&str>,
    argv: Option<&[String]>,
    cwd: Option<&str>,
    env: Option<&BTreeMap<String, String>>,
    services: Option<&ExecServicesRequest>,
) -> Result<ValidatedCommand, AppError> {
    let (mode, command_value, argv_value, command_argv) = match (command, argv) {
        (Some(_), Some(_)) => {
            return Err(invalid_field(
                "dev_exec_command_invalid",
                "command",
                "supply either command (shell string) or argv (direct list), not both",
            ));
        }
        (None, None) => {
            return Err(invalid_field(
                "dev_exec_command_invalid",
                "command",
                "supply command (shell string) or argv (direct list)",
            ));
        }
        (Some(raw), None) => {
            if raw.trim().is_empty() || raw.len() > MAX_COMMAND_BYTES || raw.contains('\0') {
                return Err(invalid_field(
                    "dev_exec_command_invalid",
                    "command",
                    format!(
                        "command must be non-empty and at most {MAX_COMMAND_BYTES} bytes without NUL"
                    ),
                ));
            }
            (
                "shell",
                Some(raw.to_owned()),
                Vec::new(),
                vec!["/bin/bash".to_owned(), "-lc".to_owned(), raw.to_owned()],
            )
        }
        (None, Some(items)) => {
            validate_argv(items)?;
            ("argv", None, items.to_vec(), items.to_vec())
        }
    };
    let cwd = validate_cwd(cwd)?;
    let env = validate_env(env)?;
    let services = validate_services(services);
    Ok(ValidatedCommand {
        mode,
        command: command_value,
        argv: argv_value,
        command_argv,
        cwd,
        env,
        services,
    })
}

/// Validate a foreground exec request.
///
/// # Errors
///
/// Validation refusals (`400`) naming `command`, `argv`, `cwd`, `env`, `timeout_seconds` or
/// `exec_id`.
pub fn validate_exec_request(
    command: Option<&str>,
    argv: Option<&[String]>,
    cwd: Option<&str>,
    env: Option<&BTreeMap<String, String>>,
    timeout_seconds: Option<u32>,
    exec_id: Option<&str>,
    services: Option<&ExecServicesRequest>,
) -> Result<ValidatedExec, AppError> {
    let timeout_seconds = validate_exec_timeout(timeout_seconds)?;
    let exec_id = validate_exec_id(exec_id)?;
    let command = validate_command(command, argv, cwd, env, services)?;
    Ok(ValidatedExec {
        command,
        timeout_seconds,
        exec_id,
    })
}

/// The effective absolute work directory inside the container for a normalized relative cwd and
/// the resolved spec workdir.
#[must_use]
pub fn effective_relative_cwd(spec_workdir: &str, request_cwd: Option<&str>) -> String {
    let candidate = match request_cwd {
        Some(cwd) => cwd.trim(),
        None => spec_workdir.trim(),
    };
    if candidate.is_empty() || candidate == "." {
        ".".to_owned()
    } else {
        candidate.to_owned()
    }
}

/// The absolute container work directory for a relative cwd (`.` = workspace root).
#[must_use]
pub fn absolute_workdir(relative: &str) -> String {
    if relative.is_empty() || relative == "." {
        DEV_CONTAINER_WORKSPACE_ROOT.to_owned()
    } else {
        format!("{DEV_CONTAINER_WORKSPACE_ROOT}/{relative}")
    }
}

/// Run directory for a foreground exec id (`/tmp/coding-dev/runs/exec-<id>`).
#[must_use]
pub fn exec_run_dir(exec_id: &str) -> String {
    format!("{RUNS_DIR}/exec-{exec_id}")
}

/// Run directory for a background command id.
#[must_use]
pub fn command_run_dir(command_id: &str) -> String {
    format!("{RUNS_DIR}/command-{command_id}")
}

/// Run directory for a service name.
#[must_use]
pub fn service_run_dir(name: &str) -> String {
    format!("{RUNS_DIR}/service-{name}")
}

/// Log file of a background command or service.
#[must_use]
pub fn run_log_path(run_dir: &str) -> String {
    format!("{run_dir}/output.log")
}

/// The exact argv that runs one foreground command under the fixed supervisor.
#[must_use]
pub fn foreground_argv(
    run_dir: &str,
    timeout_ms: u64,
    workdir: &str,
    env: &[(String, String)],
    command_argv: &[String],
) -> Vec<String> {
    let mut argv = vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        RUNNER_SCRIPT.to_owned(),
        "coding-dev-runner".to_owned(),
        "fg".to_owned(),
        run_dir.to_owned(),
        timeout_ms.to_string(),
        workdir.to_owned(),
        env.len().to_string(),
    ];
    for (name, value) in env {
        argv.push(format!("{name}={value}"));
    }
    argv.push("--".to_owned());
    argv.extend(command_argv.iter().cloned());
    argv
}

/// The exact argv that starts one background command/service through the fixed start script.
#[must_use]
pub fn background_start_argv(
    run_dir: &str,
    timeout_ms: u64,
    workdir: &str,
    env: &[(String, String)],
    command_argv: &[String],
) -> Vec<String> {
    let mut argv = vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        START_BACKGROUND_SCRIPT.to_owned(),
        "coding-dev-bg".to_owned(),
        RUNNER_SCRIPT.to_owned(),
        run_dir.to_owned(),
        timeout_ms.to_string(),
        workdir.to_owned(),
        env.len().to_string(),
    ];
    for (name, value) in env {
        argv.push(format!("{name}={value}"));
    }
    argv.push("--".to_owned());
    argv.extend(command_argv.iter().cloned());
    argv
}

/// The exact argv that collects the tail of a foreground run's stdout and stderr.
#[must_use]
pub fn collect_argv(run_dir: &str, stdout_cap: usize, stderr_cap: usize) -> Vec<String> {
    // COLLECT_SCRIPT itself tails `cap + 1` bytes so the caller can tell at a glance whether the
    // stream was cut; passing the cap unmodified avoids a second increment that would clip the
    // final byte of the tail.
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        COLLECT_SCRIPT.to_owned(),
        "coding-dev-collect".to_owned(),
        format!("{run_dir}/stdout.log"),
        stdout_cap.to_string(),
        format!("{run_dir}/stderr.log"),
        stderr_cap.to_string(),
    ]
}

/// The exact argv that stops (or cancels) a run's process group.
#[must_use]
pub fn stop_argv(run_dir: &str) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        STOP_SCRIPT.to_owned(),
        "coding-dev-stop".to_owned(),
        run_dir.to_owned(),
    ]
}

/// The exact argv that reads one run's current state or completed result JSON.
#[must_use]
pub fn status_argv(run_dir: &str) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        STATUS_SCRIPT.to_owned(),
        "coding-dev-status".to_owned(),
        run_dir.to_owned(),
    ]
}

/// The exact argv that streams the bounded tail of a log file.
#[must_use]
pub fn log_tail_argv(log_path: &str, cap: u32) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        LOG_TAIL_SCRIPT.to_owned(),
        "coding-dev-log".to_owned(),
        log_path.to_owned(),
        cap.to_string(),
    ]
}

/// The exact argv that probes one loopback HTTP port inside the container.
#[must_use]
pub fn probe_argv(port: u16, path: &str, timeout_seconds: u32, pid: Option<i64>) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        PROBE_SCRIPT.to_owned(),
        "coding-dev-probe".to_owned(),
        port.to_string(),
        path.to_owned(),
        timeout_seconds.to_string(),
        PROBE_BODY_CAP_BYTES.to_string(),
        pid.map_or_else(|| "0".to_owned(), |value| value.to_string()),
    ]
}

/// The exact argv that checks which interfaces a port is listening on.
#[must_use]
pub fn loopback_check_argv(port: u16) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        LOOPBACK_SCRIPT.to_owned(),
        "coding-dev-loopback".to_owned(),
        port.to_string(),
    ]
}

/// The exact argv that starts the built-in PostgreSQL 19 service.
#[must_use]
pub fn postgres_start_argv(run_dir: &str, port: u16) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        POSTGRES_START_SCRIPT.to_owned(),
        "coding-dev-postgres".to_owned(),
        run_dir.to_owned(),
        port.to_string(),
    ]
}

/// The exact argv that starts the built-in Redis service.
#[must_use]
pub fn redis_start_argv(run_dir: &str, port: u16) -> Vec<String> {
    vec![
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        REDIS_START_SCRIPT.to_owned(),
        "coding-dev-redis".to_owned(),
        run_dir.to_owned(),
        port.to_string(),
    ]
}

/// Tail-bounded view of a captured output stream: the last `cap` bytes and whether anything was
/// clipped, using the runner's total byte count when supplied.
#[must_use]
pub fn bounded_tail(raw: &str, total_bytes: Option<u64>, cap: usize) -> (String, bool) {
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let total = total_bytes.unwrap_or(raw_len);
    let truncated = total > u64::try_from(cap).unwrap_or(u64::MAX);
    let tail = if raw.len() > cap {
        let mut start = raw.len() - cap;
        while start < raw.len() && !raw.is_char_boundary(start) {
            start += 1;
        }
        raw.get(start..).unwrap_or("").to_owned()
    } else {
        raw.to_owned()
    };
    (tail, truncated || raw.len() > cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwd_validation_refuses_escape_and_accepts_relative() {
        assert_eq!(validate_cwd(None).unwrap(), None);
        assert_eq!(validate_cwd(Some(".")).unwrap(), None);
        assert_eq!(
            validate_cwd(Some("sources/a")).unwrap().as_deref(),
            Some("sources/a")
        );
        assert!(validate_cwd(Some("../outside")).is_err());
        assert!(validate_cwd(Some("/workspace")).is_err());
    }

    #[test]
    fn exec_timeout_and_env_limits_are_bounded() {
        assert_eq!(validate_exec_timeout(None).unwrap(), 120);
        assert_eq!(validate_exec_timeout(Some(86_400)).unwrap(), 86_400);
        assert!(validate_exec_timeout(Some(90_000)).is_err());
        assert!(validate_exec_timeout(Some(0)).is_err());
        let mut env = BTreeMap::new();
        for index in 0..33 {
            env.insert(format!("VAR_{index}"), "v".to_owned());
        }
        assert!(validate_env(Some(&env)).is_err());
        env.remove("VAR_32");
        assert_eq!(validate_env(Some(&env)).unwrap().len(), 32);
        let secret = BTreeMap::from([("DATABASE_PASSWORD".to_owned(), "x".to_owned())]);
        assert!(validate_env(Some(&secret)).is_err());
    }

    #[test]
    fn ports_refuse_privileged_and_reserved_8000() {
        assert!(validate_port(1024).is_ok());
        assert!(validate_port(65_535).is_ok());
        assert!(validate_port(1023).is_err());
        assert!(validate_port(8000).is_err());
    }

    #[test]
    fn bounded_tail_keeps_the_last_bytes_and_reports_truncation() {
        let raw = "x".repeat(40);
        let (tail, truncated) = bounded_tail(&raw, Some(64), 16);
        assert!(truncated);
        assert_eq!(tail.len(), 16);
        let (tail, truncated) = bounded_tail("short", Some(5), 16);
        assert!(!truncated);
        assert_eq!(tail, "short");
    }

    #[test]
    fn run_argv_carries_command_and_env_as_positionals() {
        let env = vec![("FOO".to_owned(), "bar baz".to_owned())];
        let command = vec![
            "/bin/bash".to_owned(),
            "-lc".to_owned(),
            "echo hi".to_owned(),
        ];
        let argv = foreground_argv(
            "/tmp/coding-dev/runs/exec-abc",
            30_000,
            "/workspace/sub",
            &env,
            &command,
        );
        assert_eq!(argv[0], "/bin/bash");
        assert_eq!(argv[1], "-c");
        assert_eq!(argv[3], "coding-dev-runner");
        assert_eq!(argv[4], "fg");
        assert_eq!(argv[5], "/tmp/coding-dev/runs/exec-abc");
        assert_eq!(argv[6], "30000");
        assert_eq!(argv[7], "/workspace/sub");
        assert_eq!(argv[8], "1");
        assert_eq!(argv[9], "FOO=bar baz");
        assert_eq!(argv[10], "--");
        assert_eq!(&argv[11..], &command[..]);
    }

    #[test]
    fn exec_ids_are_tokens_only() {
        assert!(validate_exec_id(Some("run-1")).is_ok());
        assert!(validate_exec_id(Some("../escape")).is_err());
        assert!(validate_exec_id(Some(".")).is_err());
        assert!(validate_exec_id(Some("..")).is_err());
        assert!(validate_exec_id(None).is_ok());
    }

    /// PID 1 of a container may never reap an orphan: a dead group must not count as running.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_group_of_zombies_is_gone() {
        use std::os::unix::process::CommandExt as _;

        let run_dir = std::env::temp_dir().join(format!("coding-zombie-{}", std::process::id()));
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let mut child = std::process::Command::new("sleep")
            .arg("300")
            .process_group(0)
            .spawn()
            .expect("spawn sleep");
        std::fs::write(run_dir.join("pid"), child.id().to_string()).expect("pid file");
        let run_dir_text = run_dir.to_str().expect("utf-8 run dir");
        let run = |argv: Vec<String>| {
            let output = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("run the script");
            serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("one JSON line")
        };
        let before = run(status_argv(run_dir_text));
        // Nothing waits for the child before the end of the test, so it stays a zombie.
        let stopped = run(stop_argv(run_dir_text));
        let after = run(status_argv(run_dir_text));
        child.kill().expect("the child is still ours");
        child.wait().expect("reap the child");
        let _ = std::fs::remove_dir_all(&run_dir);
        assert_eq!(before["status"], "running", "{before}");
        assert_eq!(stopped["process_group_gone"], true, "{stopped}");
        assert_eq!(stopped["forced"], false, "{stopped}");
        assert_eq!(after["status"], "exited", "{after}");
    }

    /// `/proc/<pid>/stat` shows a zombie as soon as the main thread has exited, also while another
    /// thread still runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_without_its_main_thread_is_alive_and_stopped() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

        const SOURCE: &str = "#include <pthread.h>\n#include <signal.h>\n#include <unistd.h>\n\
            static void *run(void *arg) { for (;;) pause(); return arg; }\n\
            int main(void) { pthread_t thread; signal(SIGTERM, SIG_IGN);\n\
            if (pthread_create(&thread, 0, run, 0)) return 1; pthread_exit(0); }\n";

        let run_dir = std::env::temp_dir().join(format!("coding-threads-{}", std::process::id()));
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let source = run_dir.join("threads.c");
        let program = run_dir.join("threads");
        std::fs::write(&source, SOURCE).expect("source");
        // Rust itself links with `cc`, so it is there wherever this test was built.
        let built = std::process::Command::new("cc")
            .arg("-pthread")
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .status()
            .expect("run cc");
        assert!(built.success(), "cc: {built}");
        let mut child = std::process::Command::new(&program)
            .process_group(0)
            .spawn()
            .expect("spawn the program");
        let pid = child.id();
        std::fs::write(run_dir.join("pid"), pid.to_string()).expect("pid file");
        let stat = format!("/proc/{pid}/stat");
        let mut main_exited = false;
        for _ in 0..500 {
            main_exited = std::fs::read_to_string(&stat).is_ok_and(|text| text.contains(") Z "));
            if main_exited {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let run_dir_text = run_dir.to_str().expect("utf-8 run dir");
        let run = |argv: Vec<String>| {
            let output = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("run the script");
            serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("one JSON line")
        };
        let before = run(status_argv(run_dir_text));
        let stopped = run(stop_argv(run_dir_text));
        let ended = child.try_wait().expect("child status");
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&run_dir);
        assert!(main_exited, "the main thread never exited");
        assert_eq!(before["status"], "running", "{before}");
        assert_eq!(stopped["forced"], true, "{stopped}");
        assert_eq!(stopped["process_group_gone"], true, "{stopped}");
        assert_eq!(
            ended.and_then(|status| status.signal()),
            Some(9),
            "the stop script killed it"
        );
    }
}
