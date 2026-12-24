# source: coding docs/plans/clean-code/stories/U11-dev-container-commands.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: dev-container commands, services and logs

  @verify=CC-U11-01
  Scenario: shell exec runs a repository command and returns exit code and bounded output
    Given a running dev container with a repository script that prints 40 KiB and exits 3
    When the caller runs `bash scripts/check.sh` with a timeout of 30 s
    Then the result has exit code 3, a duration, the output tail marked `truncated: true`, and the container stays running

  @verify=CC-U11-02
  Scenario: cancellation stops a long command without destroying the container
    Given a running dev container and a command that sleeps until cancelled
    When the caller cancels the running exec
    Then the result reports cancelled, the process group is gone, and a following exec in the same container succeeds

  @verify=CC-U11-03
  Scenario: a background command starts, is log-tailed and stopped
    Given a running dev container
    When the caller starts `python3 -m http.server 9123` in the background, reads its log tail, and stops it
    Then the command is listed as running, the log tail is returned bounded, and stopping it leaves the port free

  @verify=CC-U11-04
  Scenario: throwaway Postgres and Redis export DSNs to the child only
    Given a running dev container and a command that validates `DATABASE_URL` and `REDIS_URL` and prints the postgres version
    When the caller runs it with `services: {postgres: true, redis: true}`
    Then the command sees PostgreSQL 19 and Redis URLs, and the dev-env status does not expose those values to another command

  @verify=CC-U11-05
  Scenario: a custom service starts, probes on loopback and stops
    Given a resolved spec with one custom service on port 9124
    When the caller starts services and probes the service path, then stops it
    Then the probe returns the service body on loopback, and the stop reports the process group ended

  @verify=CC-U11-06
  Scenario: a service bound beyond loopback is refused and stopped
    Given a custom service that binds 0.0.0.0 on its declared port
    When the caller starts it
    Then the start reports `not_loopback` and the process is stopped, never left listening

  @verify=CC-U11-07
  Scenario: rootless Docker builds an image without credentials
    Given a dev container whose manifest mounts the repository Dockerfile and a small build context
    When the caller runs `docker build -t local/test .`
    Then the build succeeds with no registry credential in the environment and the image is visible to `docker image ls` inside the container

  @verify=CC-U11-08
  Scenario: invalid exec and service requests are refused with typed errors
    Given requests with timeout 90000 s, a `cwd` of `../outside`, a port 8000 and 33 env entries
    When each is submitted
    Then each is refused with a typed 400/422 naming the field, and no process starts
