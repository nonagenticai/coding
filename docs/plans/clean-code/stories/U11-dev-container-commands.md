# U11 — dev-container commands, services and logs

## Goal

A session can run arbitrary repository commands in its dev container — shell command or argv, with `cwd`, bounded non-secret env and timeout — and receives exit code, signal, duration and bounded stdout/stderr; background commands and loopback services (PostgreSQL 19 throwaway, Redis, up to eight custom services) start, list, log-tail, probe and stop; rootless Docker builds and compose tests run without credentials; a cancelled command kills its process group without destroying the container.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (extends the session exec/service surface inside the dev container) |
| Benefits | enabling — reproduces the local bash toolchain a Claude session uses today through coding (ARCHITECTURE.md §8.3) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.3 | main@cd1941f |
| Code | `src/routes/sessions.rs:473,504,534,562,591` exec/services routes; `src/sessions/runtime.rs:749,797,968,988,1070` | main@cd1941f |
| Code | `src/sessions/model.rs:21-35` exec/service caps; `src/runner/exec.rs:1236-1540` throwaway Postgres/Redis provisioning; `src/runner/command.rs:47` allowlist | main@cd1941f |
| Code | `src/sandbox.rs:33-114` runner capabilities and Pod resources | main@cd1941f |
| Test | `tests/dev_env.rs::dev_exec_shell_returns_exit_code_and_bounded_output` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Sessions run allowlisted argv only (no shell), with a 300 s exec timeout and 32 KiB/16 KiB output caps (`src/sessions/model.rs:21-25`); services are loopback-only, ≤ 8, with readiness probes (`src/routes/sessions.rs:504-591`); the `command` job kind starts a throwaway PostgreSQL 19 and Redis (`src/runner/command.rs`). There is no shell, no background-command surface, no Docker and no log-tail API.

## User story

As a Claude session in a dev container, I want to run the repository's own shell commands, scripts, tests and services and read their results, so that I can reproduce the local development loop coding-only.

## Parts and acceptance criteria

### P1 — exec with shell, argv, timeouts and cancellation

`POST /api/dev-envs/exec` runs either `/bin/bash -lc <command>` or an argv list directly, with `cwd` inside the workspace, bounded non-secret env additions and a timeout; the typed result `coding.dev_exec/1` carries exit code, signal, duration, bounded stdout/stderr (`truncated` flags), `timed_out` and cancellation state. Cancellation kills the process group, not the container; unauthenticated network calls are the command's own; no secret is injected.

@verify=CC-U11-01
Scenario: shell exec runs a repository command and returns exit code and bounded output
  Given a running dev container with a repository script that prints 40 KiB and exits 3
  When the caller runs `bash scripts/check.sh` with a timeout of 30 s
  Then the result has exit code 3, a duration, the output tail marked `truncated: true`, and the container stays running
Verify: `tests/dev_env.rs::dev_exec_shell_returns_exit_code_and_bounded_output` — proves CC-U11-01

@verify=CC-U11-02
Scenario: cancellation stops a long command without destroying the container
  Given a running dev container and a command that sleeps until cancelled
  When the caller cancels the running exec
  Then the result reports cancelled, the process group is gone, and a following exec in the same container succeeds
Verify: `tests/dev_env.rs::dev_exec_cancel_kills_process_group_only` — proves CC-U11-02

### P2 — background commands and logs

A command can be started in the background, listed, log-tailed (bounded), and stopped; logs remain readable after exit; a background command's process group is stopped by its stop or by container close.

@verify=CC-U11-03
Scenario: a background command starts, is log-tailed and stopped
  Given a running dev container
  When the caller starts `python3 -m http.server 9123` in the background, reads its log tail, and stops it
  Then the command is listed as running, the log tail is returned bounded, and stopping it leaves the port free
Verify: `tests/dev_env.rs::dev_background_command_start_log_and_stop` — proves CC-U11-03

### P3 — services

Built-in `postgres` (PostgreSQL 19 throwaway) and `redis` services export their DSNs to the commanding child only; custom services from the resolved spec (≤ 8) start, list, log-tail, probe on loopback and stop; ports are 1024–65535 (never 8000) and a service bound beyond loopback is reported and stopped; lifetime is bounded by the container and the service ceiling.

@verify=CC-U11-04
Scenario: throwaway Postgres and Redis export DSNs to the child only
  Given a running dev container and a command that validates `DATABASE_URL` and `REDIS_URL` and prints the postgres version
  When the caller runs it with `services: {postgres: true, redis: true}`
  Then the command sees PostgreSQL 19 and Redis URLs, and the dev-env status does not expose those values to another command
Verify: `tests/dev_env.rs::dev_services_postgres_and_redis_export_dsns` — proves CC-U11-04

@verify=CC-U11-05
Scenario: a custom service starts, probes on loopback and stops
  Given a resolved spec with one custom service on port 9124
  When the caller starts services and probes the service path, then stops it
  Then the probe returns the service body on loopback, and the stop reports the process group ended
Verify: `tests/dev_env.rs::dev_service_custom_start_probe_stop` — proves CC-U11-05

@verify=CC-U11-06
Scenario: a service bound beyond loopback is refused and stopped
  Given a custom service that binds 0.0.0.0 on its declared port
  When the caller starts it
  Then the start reports `not_loopback` and the process is stopped, never left listening
Verify: `tests/dev_env.rs::dev_service_non_loopback_refused` — proves CC-U11-06

### P4 — Docker and typed limits

Rootless Docker/buildkit supports `docker build` and compose tests without any registry credential; images stay in the container volume and count against the disk bound. Over-cap or malformed exec/service requests (timeout above max, env over cap, port 8000, cwd escaping the workspace) are typed 400/422s before execution.

@verify=CC-U11-07
Scenario: rootless Docker builds an image without credentials
  Given a dev container whose manifest mounts the repository Dockerfile and a small build context
  When the caller runs `docker build -t local/test .`
  Then the build succeeds with no registry credential in the environment and the image is visible to `docker image ls` inside the container
Verify: `tests/dev_env.rs::dev_docker_build_without_credentials` — proves CC-U11-07

@verify=CC-U11-08
Scenario: invalid exec and service requests are refused with typed errors
  Given requests with timeout 90000 s, a `cwd` of `../outside`, a port 8000 and 33 env entries
  When each is submitted
  Then each is refused with a typed 400/422 naming the field, and no process starts
Verify: `tests/dev_env.rs::dev_exec_and_service_limits_are_typed` — proves CC-U11-08

## Dependencies

- U10 (running workspace dev container); U9 for services/env in the spec.

## Out of scope

- Running `gh` or any GitHub credential-bearing command inside the container; `gh`-shelling scripts stay CI-only.
- Pulling or pushing images (no registry credential in the Pod).
- Interactive TTY/PTY sessions; streaming protocols beyond bounded output and log tails.
- Structured job plans (`test`/`check`/`lint`/`build`/`evaluate`) — unchanged.

## Definition of ready

- [ ] **Independent** — adds dev-env exec/command/service routes; existing session routes and job kinds are unchanged.
- [ ] **Negotiable** — result fields and limits are fixed; exact output caps and default timeouts are settled at delivery.
- [ ] **Valuable** — gives a coding-only session the shell, scripts and services it uses today under bash (`src/sessions/model.rs:21-35`).
- [ ] **Estimable** — baseline `main@cd1941f`; session runtime services, command service rules and Pod caps are cited.
- [ ] **Small** — one issue, one branch, one PR; one exec/command/service surface over the U10 container.
- [ ] **Testable** — every scenario names a test target in `tests/dev_env.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U11-01` — shell exec with exit code and bounded output | to fill at delivery (`tests/dev_env.rs::dev_exec_shell_returns_exit_code_and_bounded_output`) |
| `CC-U11-02` — cancel kills process group only | to fill at delivery (`tests/dev_env.rs::dev_exec_cancel_kills_process_group_only`) |
| `CC-U11-03` — background command start/log/stop | to fill at delivery (`tests/dev_env.rs::dev_background_command_start_log_and_stop`) |
| `CC-U11-04` — Postgres and Redis export DSNs | to fill at delivery (`tests/dev_env.rs::dev_services_postgres_and_redis_export_dsns`) |
| `CC-U11-05` — custom service start/probe/stop | to fill at delivery (`tests/dev_env.rs::dev_service_custom_start_probe_stop`) |
| `CC-U11-06` — non-loopback service refused | to fill at delivery (`tests/dev_env.rs::dev_service_non_loopback_refused`) |
| `CC-U11-07` — Docker build without credentials | to fill at delivery (`tests/dev_env.rs::dev_docker_build_without_credentials`) |
| `CC-U11-08` — invalid requests typed | to fill at delivery (`tests/dev_env.rs::dev_exec_and_service_limits_are_typed`) |
