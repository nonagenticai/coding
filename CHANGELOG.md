# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Size-aware dependency-cache time limits in the runner, with restore phase timings. Restore
  no longer stops at a fixed 90 s cap: once the GET response declares the archive size (its
  `Content-Length`, or the offer's `max_bytes` when absent), the download, unpack and install
  share an allowance of `90 s + archive_size / 1 MiB/s` (706 s for a 616 MiB archive and
  900 s for the 1.5 GiB maximum), capped at 900 s and never past the job deadline; the
  request and headers still wait at most 90 s. The restore outcome log lines keep their
  prefix and reason strings and now also report `download_ms` and `unpack_ms` alongside `ms`
  (0 for a phase not reached), so download versus unpack cost is observable. A save packs
  under a bounded allowance (at most the 900 s ceiling) and then uploads within
  `180 s + archive_size / 4 MiB/s` (about 334 s for a 616 MiB archive, capped at 900 s) sized
  from the compressed archive, still stopping 45 s before the job deadline. A stalled or
  over-limit transfer remains `not restored (time limit)` / `not saved (time limit)` and never
  changes the job verdict.

### Added

- Storage-side per-job scoping for the dependency cache. For each cache-eligible job the worker
  now mints two short-lived storage sessions through the storage backend's STS `AssumeRole` API
  from the worker-only parent identity: a read session whose inline policy allows only
  `s3:GetObject` on the exact object key resource (`arn:aws:s3:::<bucket>/<key>`, no wildcard)
  and a write session whose inline policy allows only `s3:PutObject` on the same exact object
  key and denies `PutObject` carrying `x-amz-copy-source`. Neither policy grants list, delete,
  copy, multipart or bucket actions, and no job input can influence the key or the policy. The
  signed GET URL uses the read session and the signed PUT URL the write session; each presigned
  URL carries its session token as `X-Amz-Security-Token` in the canonical query and signature,
  and its lifetime is capped at the session's remaining lifetime (minus a small margin) so it
  never outlives its session. Session duration is the job deadline plus a 900 s margin (minimum
  900 s, capped at the backend maximum of seven days); a job whose deadline needs a longer
  session gets no offer and runs uncached. Any STS HTTP error, timeout, rejected policy or
  unusable response, or an absent/invalid STS configuration, logs a non-secret warning (HTTP
  status and XML error code only) and returns no offer: the job runs uncached and cache
  availability never decides the job verdict. The hourly sweep stays on the parent static
  credential and never runs on a per-job session. The new optional non-secret setting is
  `CODING_DEPENDENCY_CACHE_STS_ROLE` (default
  `arn:aws:iam::000000000000:role/coding-dependency-cache`); STS shares the
  `CODING_DEPENDENCY_CACHE_ENDPOINT` origin, the region signs both S3 and STS, and the required
  parent storage identity policy and worker Secret (`coding-dependency-cache`, `access_key` /
  `secret_key`) are documented in the runbook. The `dependency_cache` spec offer
  (`get_url`, `put_url`, `max_bytes`) and the runner are unchanged. Splitting the retention
  sweep onto a dedicated delete-only storage identity remains a separate follow-up.
- `POST /api/workspaces/archive` (`{id, revision?}`) downloads a workspace's whole working tree,
  or one recorded revision, as a streaming, reproducible `application/gzip` tar with
  `x-workspace-revision` and `x-workspace-files` headers — one request instead of tens of
  thousands of per-file `/api/workspaces/blob` calls. It is tenant-scoped and ready-checked like
  the other workspace routes, refuses a missing blob (`409 workspace_blob_missing`) and a tree
  over the shared caps (`413 workspace_too_large`) before streaming, and packs through
  `source_archive::PackStream` in bounded blob batches over bounded channels so memory does not
  grow with the tree (~30k files / 580 MB). The bytes equal `source_archive::pack` over the same
  tree and verify against `POST /api/workspaces/tree` checksums. HTTP-only binary route (not a
  catalog/MCP action).
- Storage-side per-job scoping for the compilation cache proxy. At Pod creation the worker now
  mints one short-lived storage session per job through the storage backend's STS `AssumeRole`
  API using a worker-only parent identity, with an inline session policy limited to exactly the
  job's worker-fixed read prefixes (`s3:GetObject`) and write prefix (`s3:PutObject`) and an
  explicit `Deny` on `PutObject` carrying `x-amz-copy-source`; listing, deletion, copy actions
  and every out-of-scope resource are not granted. The session lifetime is the job deadline plus
  a 900 s margin (minimum 900 s; beyond the backend maximum the job runs uncached). The
  cache-proxy sidecar receives only the per-job session access key, secret key and session token
  as literal sidecar-only environment values (`CODING_CACHE_PROXY_ACCESS_KEY_ID`,
  `CODING_CACHE_PROXY_SECRET_ACCESS_KEY`, `CODING_CACHE_PROXY_SESSION_TOKEN`), signs every
  outbound request with the session credential and includes the signed `x-amz-security-token`
  header; job Pods carry no parent identity, no static cache Secret reference and no credential
  in the runner container. If the STS call fails, returns an unusable response, or no STS
  identity is configured, the Pod is created without the cache sidecar or cache environment and
  the job runs uncached without changing the verdict. New worker settings:
  `CODING_CACHE_PROXY_STS_ENDPOINT`, `CODING_CACHE_PROXY_STS_REGION` (optional),
  `CODING_CACHE_PROXY_STS_ROLE`, `CODING_CACHE_PROXY_STS_ACCESS_KEY` and
  `CODING_CACHE_PROXY_STS_SECRET_KEY`; `CODING_CACHE_PROXY_SECRET` and the static job-secret
  path are retired. Provisioning the parent storage identity, worker Secret reference/egress,
  new runner image digest and live separate-test-bucket verification is a separate change; CI
  covers the session-policy builder and evaluation matrix, signed STS request vectors, proxy
  session-token signing and mock-STS Pod tests. A retention sweeper identity (delete-only, never
  issued to job Pods) remains a separate follow-up.
- Compilation cache storage-signing proxy sidecar. The runner container no longer holds a
  storage credential: its sccache runs in anonymous S3 mode against a loopback native sidecar
  (`cache-proxy`, `initContainers` with `restartPolicy: Always`) that holds the only credential
  (its own Secret reference), accepts only GET/HEAD/PUT on one bucket and worker-fixed
  per-tenant/repository prefixes plus internal `/healthz`, rejects queries (list/delete/copy/
  multipart), `x-amz-*` and unknown headers, absolute targets, other Host values, traversal and
  double-encoded paths and oversize objects, and forwards signed SigV4 requests. Default-branch
  allowlisted jobs read/write `<base><tenant>/<repo>/main/`; branch jobs read their own prefix
  first with a main-prefix read fallback and write only their own branch prefix; uploaded,
  foreign and inline jobs are isolated to a per-job `uploads/` prefix. A GitHub git source is
  fetched service-side and handed over as an upload with the worker-set validated repository/ref
  `origin` (any caller-supplied origin is stripped), so it keeps the main/branch scope. The runner
  probes the proxy within a bounded readiness window, falls back to uncached execution or one
  wrapper-free retry, and reports cache stats only when its server answered; cache failure never
  becomes the verdict. The sidecar requests 10m CPU / 32Mi memory (meeting the namespace LimitRange
  minimum) and limits 100m CPU / 64Mi; the runner container's limits subtract 100m/64Mi so Pod
  limit totals stay 19Gi/4 CPU (heavy) and 2Gi/1 CPU (light), and Pod memory request totals rise
  16Mi above the base tier (2064Mi heavy, 1040Mi light); the sidecar has its
  own 256 MiB temp volume with at most two concurrent PUT buffers against a 128 MiB object ceiling;
  worker logs read `?container=runner`. The runner sets `PR_SET_DUMPABLE=0` at startup (the
  `/proc` confinement test is meaningful on Linux CI only). New worker/runner settings:
  `CODING_CACHE_PROXY_MAX_OBJECT_BYTES` (default 64 MiB, ceiling 128 MiB),
  `CODING_SCCACHE_DEFAULT_BRANCH` (default `main`) and `CODING_CACHE_READY_TIMEOUT_MS`
  (default 3000 ms). The static proxy-Secret credential path in this entry was superseded by
  the storage-side per-job STS session entry above; provisioning the new runner image digest is
  a separate change, and the existing shared cache credentials are no longer referenced by job
  Pods.
- The bounded `command` kind now uses the dependency cache and reports `cache {hits, misses,
  errors}` like a `test` job when the source is a single Rust tree (`Cargo.toml` at the source
  root) or the argv's program is `cargo`: the worker offers the same kind of archive (keyed by
  tenant, source, ref and `command`), the runner restores it before the command and saves the
  built registry dependencies afterwards. Any other command runs untouched — no archive fetch, no
  save, no `cache` field. Workspace uploads stay in the `uploads/` sccache namespace; the trusted
  `git/` namespace remains git-only.
- No-cache job mode for designated tenants: `CODING_SCCACHE_DISABLED_TENANTS` (worker,
  comma-separated tenant ids/uuid strings) makes those tenants' job Pods carry no cache
  environment, no cache Secret references, no cache volume and no dependency-cache offer, and
  the runner runs the plain build/test without starting or querying sccache and with
  `result.cache` absent. Unset leaves the cache on for every tenant; a present but empty,
  blank, unreadable or malformed value disables the compilation and dependency caches for every
  tenant (fail-safe) with a startup log line naming the setting's state (listed tenant ids only,
  no secrets). Cost: listed tenants' builds are cold. See the runbook's "No-cache job mode".
- Light lane (#333). Every job has a `tier`, classified from its kind and input and shown on the job.
  On a worker with a memory floor (`CODING_NODE_METRICS_URL` and `CODING_NODE_METRICS_INSTANCE`),
  `test`, `lint`, `check` and `command` with a profile other than Rust, and `analyze` with a path
  scope, run in the light slots in a 2 GiB Pod and no longer wait behind a heavy Rust job. A
  `command` that can compile Rust stays heavy. Without the floor the slots claim as before.
  `POST /api/jobs` takes `tier: "heavy"` to promote a light job; a lighter tier than the classified
  one is refused. With the floor, `ci_wait` and the GitHub calls have slots of their own. Every heavy
  job, also a promoted one, gets the large Pod.
- A light job that runs out of memory fails as `out_of_memory` and is retried once as a heavy job,
  recorded as `escalation` on the job and in its result.
- No light Pod starts while the node that runs the job Pods has less than
  `CODING_LIGHT_MIN_FREE_MEMORY_MIB` available memory or `CODING_LIGHT_MIN_FREE_SHM_MIB` free
  `/dev/shm`. A worker without the floor uses at most one light slot.
- A worker that is shut down by a deployment no longer uses up an attempt of the jobs it runs, at
  most 10 times for one job. A worker that crashes still does.
- Rust `test`, `lint`, `check` and `build` jobs take `options.packages` and `options.features`, and
  `test` jobs `options.test_targets`, so only those are built: on MCP, the generated actions and
  `coding check` (`--package`, `--features`, `--test-target`). `result.build_scope` and the summary
  name what was built and say that dependent crates were not. A name that is no workspace member,
  such as a dependency, or a feature no selected package has, is refused. Test history marks such a
  run `partial`, and quality scores do not take it for the whole project. Off until the API and the
  worker both set `CODING_RUNNER_BUILD_SELECTION=1`, together with a runner image that has them
  (#337).
- A gate on a workspace, inline or uploaded tree without the profile's marker file is refused at
  submission with `400 profile_marker_missing`, naming the file, the profiles that match and the
  directories that can be used as `root`, instead of ending `unsupported` after the queue (#337).
- A revision pin that is already stale is refused at submission with `409 revision_conflict` (#337).
- The `tests` analysis family reports tests that cannot fail, with a separate implementation per
  language (#331): new rules `empty_test`, `tautological_assertion`, `self_referential_source`
  (Rust, Python, JavaScript, TypeScript), `unawaited_assertion` (JavaScript, TypeScript) and
  `silent_return`. A test gets at most one of these; it is a `warning` when nothing in the test
  can fail and `low` when it also makes a real check. New metrics `tests_found`, `empty_tests`,
  `tautological_tests`, `self_referential_tests`, `unawaited_tests` and `silent_return_tests`.
  The contract stays `coding.tests/1`; the engine is 1.1.0.
- `POST /api/validation/code` (`validation.code`) accepts `validation_type: "tests"` and judges the
  tests of one workspace file without a job, following helpers in the files it imports and in
  nearby test support files. A test that may assert through a function that was not read is
  reported as `not_computed`, not as `invalid`.
- `assertion_free` also judges tests that are only skipped on a condition, and no longer takes any
  function of the same name in the repository for an assertion (#331).
- The `tests` family reads Gherkin feature files (#331): `scenario_without_check`,
  `step_without_check` (once per step definition), `absence_only` and `unbound_step` are
  `warning`, `unverified_scenario` (a `@verify` id no test carries) is `low`, and `empty_test` and
  `skipped_test` also cover scenarios. Step definitions of `playwright-bdd`, `cucumber-js`,
  `pytest-bdd`, `behave` and Rust `cucumber` are followed; an executor with a fixed step list is
  described in `.coding-bdd.json`. Without either, the step checks are `not_computed`. A finding
  about a test or scenario with a `@verify` id names it in the message and in `verify_ids`. New
  metrics `scenarios_found`, `scenarios_without_check`, `steps_without_check`,
  `absence_only_scenarios`, `unbound_steps` and `unverified_scenarios`. `validation.code` with
  `validation_type: "tests"` accepts a `.feature` file. What cannot be
  judged, for example next to a runner that is not read, is undecided with a reason. A feature file
  of which no step has a definition is one `low` finding.
- The `tests` family reads files with tests first, then test support files, then other source, and
  up to 20,000 files, 128 MiB and 1 MiB per file (was 5,000, 32 MiB and 512 KiB). When a limit is
  still reached the checks say how many files of each group were not read (#331).
- The runner base image (`images/runner-base/Dockerfile`, `postgres:19`) installs
  `postgresql-19-pgvector` pinned to PGDG's PostgreSQL 19 build (`1.0.0-1.pgdg13+1`), and the
  image build asserts `CREATE EXTENSION vector` succeeds (extension version `1.0.0`, a vector
  distance and `vector_dims`), so job migrations such as strata_rag's can use pgvector in the
  throwaway PostgreSQL 19.
- `commits_create_file_changes` accepts an optional `expected_head_sha` (full 40-hex commit sha):
  a branch head that differs answers `409 head_moved` with the current head in
  `details.head_sha` and writes no blob, tree, commit or ref; on success the response echoes
  `expected_head_sha`. A malformed value is `400 invalid_request`. The ref move stays
  conditional (`force: false`, the new commit's parent is the head read), and a refusal because
  the ref moved maps to the same `409 head_moved` with the current head. `GET /api/capabilities`
  advertises `github_gateway_features: ["commits_create_file_changes.expected_head_sha"]` from
  the enforced constant.
- MCP tool scoping accepts exact catalog action tokens in `CODING_MCP_TOOLS` /
  `X-Coding-Mcp-Tools` — `<action.id>` bare (`git.push`) or `action:<action.id>` — beside
  `fixed` and the 13 action groups. An action id not in the catalog is refused (`400 -32602` on
  HTTP; startup/connection error on stdio). `fixed,git.commit,action:git.push` is 54 tools; the
  minimal `coding-unit` set (`fixed` plus `git.commit`, `git.push`, `git.merge`, `git.fetch`,
  `git.branch`, `git.continue`, `git.abort`, `git.status`) is 60 tools.
- MCP `workspace_open` and `workspace_import` accept an optional `wait_seconds` (1..=90,
  clamped; omitted or `0` unchanged; the cap stays under the ~100 s HTTP edge timeout): only
  when the response state is `creating` does the tool poll `/api/workspaces/status` until
  `ready` or `failed` or the deadline and return the final status (state, ingest progress,
  skipped entries, revision); a synchronous open/import (no `state`) or a `ready`/`failed`
  response is returned unchanged, so its own `skipped` is never overwritten by a stale
  `ingest.skipped`. A deadline expiry returns the last observed status with
  `wait_timed_out: true`, never an error.
- The runner base image carries `jq` and `curl`, for the estate's gate and record scripts.
- Docs: the README and `docs/ARCHITECTURE.md` describe repository allowlists as deployment
  environment variables (`CODING_SOURCE_REPOS`, `CODING_OUTPUT_REPOS`, `CODING_GITHUB_ADMIN_REPOS`,
  `CODING_CREATE_ORGS`, including `*/*`) rather than two fixed organisations; the S3 wire-test
  `test_filter` workaround and the absence of a synthetic git context for `command` jobs are
  documented.
- Workspace readiness is now enforced on every boundary of the async create/import state
  machine (#325): synchronous upload import and restore check `state` inside their transaction;
  testing execution jobs (`tests/run`, `coverage/run`, `tests/list`, `tests/batch`,
  `suites/execute`) refuse a non-ready workspace without storing a job; pinned-revision reads
  (annotations bundle, analyze base snapshot) and dev-container sync answer
  `409 workspace_not_ready`. Git create/import accepted under an `Idempotency-Key` record the
  key on `workspace_ingests` (migration `0043_workspace_ingest_idempotency.sql`) so a retry after
  a crash between acceptance and response storage returns the same workspace/ingest instead of
  creating a second one, and the orphan sweeper restores a creating import to `ready` (old tree
  intact) while failing a creating create.
- Async workspace create and import for git sources (migration
  `0042_workspace_async_ingest.sql`): `POST /api/workspaces` and `POST /api/workspaces/import`
  from a git repository resolve the ref and answer immediately with 201/200 and
  `state: "creating"`, then stream the pinned commit's blobs into staging and finalize in the
  background (`workspace_ingests`, `workspace_ingest_files`, `workspace_ingest_blobs`; a
  60-minute lease renewed per batch; a recovery sweeper re-drives queued or lease-expired
  ingests and fails orphaned creating workspaces). `/api/workspaces/status` reports `state`,
  `error_code`, `error_message` and `ingest` (`kind`, `state`, `files_done`, `bytes_done`, and
  the tarball stream's `skipped` entries once streaming finished (always an array, `[]` when
  nothing was skipped; the initial 201 still returns `skipped: []`). Every workspace operation except status, list and delete answers
  `409 workspace_not_ready` (retryable, `retry_after_seconds: 5`) until the workspace is ready,
  enforced at the store primitives (`SnapshotStream::open`, `apply_batch`, job source
  validation).
- The content of a `runner_log` artifact is deleted after 30 days
  (`CODING_RUNNER_LOG_RETENTION_SECONDS`); reading it then answers `410 artifact_expired`. Results
  and every other artifact are kept.
- The result of a partitioned test job names its shard in `result.partition` and in its summary.
- `job_apply_files`, and `POST /api/workspaces/apply` with `job`, apply a change set that is stored as
  an artifact: verified against the job's result, all or none, up to 2,000 files and 64 MiB.
- A mutating `command` job may delete files. They are reported in `result.deleted_files` and applied
  in the same step as the changed files.
- `result.ignored_changes` counts and names the changes a mutating job made under skipped
  directories (`dist`, `build`, `bin`, `obj`, `target`, …), which are not returned or applied.
- GitHub gateway `issues_comments_list`: the conversation comments of an issue or pull request, by
  page.
- Actions `git.merge`, `git.rebase`, `git.continue` and `git.abort`, so an agent with only MCP tools
  can merge a fetched `main`, resolve conflicts and push.
- `git.commit` action: `committer` and `trailers` (for example a `Signed-off-by:` line).
- `deliver` and `job.github_op`: `allow_moved_base` (default false) and `expected_head`.
- `POST /api/jobs/list` and `jobs_list` return the newest jobs first, not in random id order, and
  can filter by workspace. A cursor that is not one of the tenant's jobs is a 400.
- The whole output of a `command` job goes to the Pod log and so to its `runner_log` artifact; the
  result still carries the first 32 KiB of stdout and 16 KiB of stderr.
- A `command` job can run a script of its source tree: `bash <relative path> [literal args]`.
  `bash -c`, absolute paths, `..` and links that leave the tree are refused.
- The full log of every Pod job is kept as its `runner_log` artifact, not only that of a failed one,
  and credentials are redacted before a log is stored.
- A running Pod job writes `progress` events with its current phase and the last part of its output,
  readable with `job_events`.
- Short jobs (`format`, `lock`, scans, SBOMs, GitHub calls) have their own worker slot and no
  longer wait behind a long test. `CODING_WORKER_LIGHT_CONCURRENCY` sets how many (default 1, `0`
  turns it off); the number of heavy jobs that run at once is unchanged.
- The runner base image carries `chromium`, `ffmpeg`, `ffprobe` and the DejaVu fonts, with
  `CHROME_BIN` set, so browser and film tests run in a job Pod (#320).
- Rust test jobs take `options.no_fail_fast`, `options.partition` (`count:M/N` or `hash:M/N`) and
  `options.test_threads` (1..=8), on `run_test`, `job_submit` and the generated test actions. The
  defaults are unchanged. Off until the worker sets `CODING_RUNNER_TEST_RUN_OPTIONS=1`.
- GitHub gateway `issues_search` and `pulls_search`: text search that cannot leave the allowlisted
  repository.
- GitHub gateway `projects_items_list` and `projects_item_field_set` for Projects v2. They need the
  App's organization permission "Projects" (read, or read and write) and say so when it is missing.
- GitHub gateway `issues_comment_edit` and `issues_comment_delete`, for comments the App itself
  wrote.
- GitHub gateway sub-issue operations: `issues_sub_issues_list`, `issues_sub_issues_add` and
  `issues_sub_issues_remove`, by issue number and within one repository.
- GitHub gateway `actions_runs_rerun_failed` re-runs only a run's failed jobs and their dependents.
- Workflow artifacts can be read in full over the GitHub gateway. `actions_artifact_download` takes
  an `offset` and returns `next_offset` and `total_bytes`, so an archive over 1 MiB can be paged;
  `actions_artifact_file_get` lists an artifact's files or returns one of them; and
  `actions_artifact_extract` writes one file into a workspace. Archives over 32 MiB, files over
  16 MiB, symbolic links, encrypted entries and paths that escape are refused.
- GitHub gateway `actions_job_logs`: one Actions job's log as plain text. Returns the newest lines
  (`tail_lines`), or the lines matching a literal or regular-expression `pattern` with context,
  searched over the whole log. Known credential shapes are redacted before the pattern is applied,
  and omitted, shortened or unread text is reported.
- `CODING_SANDBOX_BIND_ADDR`: a separate listener for job Pods with only the four routes they call
  (source archive, changed files, report artifact, builder archive), each checked with its per-job
  token. The deployment points the worker's `CODING_API_URL` at it.
- Optional dependency cache for Rust `build`, `test`, `check` and `lint` jobs: the runner restores
  a workspace's built registry crates and saves them when they changed. One archive per tenant,
  workspace, git ref and kind, reached through URLs the worker signs; size limits and an hourly
  clean-up. It needs a bucket of its own: the sccache bucket is refused.
  Off until `CODING_DEPENDENCY_CACHE_BUCKET` is set (see the runbook).
- `POST /api/workspaces/search` (MCP `grep`) covers the whole workspace instead of stopping after
  64 MiB of text. A response that stops early (`max_results`, or a 25 s time budget) has
  `complete: false`, `incomplete_reason`, `files_remaining` and a `next_cursor` that continues it
  on the same revision.
- Dev-container `setup` commands now run once at the first successful container start, in
  order, under the exec supervisor with per-command (`setup[i].timeout`, default 120 s) and
  total (600 s) timeouts and bounded output (8 KiB stdout / 4 KiB stderr). The per-command
  outcomes are recorded on `workspace_dev_envs` (`setup_state`, `setup_result`) and returned in
  the dev-container view; a failing command marks the container `failed` with the failing
  command and exit code in `last_error` and tears the Pod down. Re-opening a running container
  never re-runs completed setup.
- `open` and `reopen` re-resolve the dev-environment definition at the workspace's current
  revision (repository manifest, persisted caller definition or ecosystem detection). A live
  container whose resolved spec differs is refused by `open` with typed
  `409 dev_env_spec_changed` naming the changed fields; `reopen` replaces the Pod under the new
  spec and records it atomically with the `starting` transition, so the row and running Pod
  never disagree. `POST /api/dev-envs/resolve` applies the same live-container guard.
- Restoring a workspace revision or its creation snapshot now tears down the workspace's dev
  container and verifies the Pod is absent (`closed`, `workspace_restored`), like workspace
  delete.
- A digest-pinned dev-env image (`images/dev-env/Dockerfile`, published by
  `.github/workflows/dev-env-image.yml` as `ghcr.io/nonagenticai/coding-dev-env-image`) adds
  rootless Docker/buildx, the `docker compose` plugin, rootlesskit/fuse-overlayfs/slirp4netns
  and BuildKit to the runner image's toolchains while keeping PostgreSQL 19 and Redis; the
  workflow builds on PRs and smokes the toolchain plus unprivileged PG19/Redis starts, and
  pushes a digest on main for `CODING_DEV_ENV_IMAGE`.

### Fixed

- Runner children (build scripts, compilers, test binaries, package managers and bounded
  commands) are spawned with an explicitly constructed environment: only the non-secret
  toolchain settings the step needs and, when the compilation cache is enabled, the local port of
  the runner-owned sccache server. Cache credentials, the job spec and per-job tokens stay in the
  runner process and never enter a child's environment; the cache still works because the runner
  starts the sccache server with its own credentials and children reach it over the local port.
- Every production process start in the service goes through one explicit-environment helper
  (the build script is the reviewed build-time exception), a CI guard refuses new direct spawns,
  and the `parity_behaviour` side service runs without inheriting the runner environment.
- The workspace retention sweep keeps an expired workspace instead of deleting it when it still
  holds unfinished work — uncommitted working-tree changes, unpushed branch commits, an open
  merge/rebase conflict, a running merge/rebase operation, an active ingest or a non-ready
  state — and logs each kept workspace with its id and reasons; only clean, pushed workspaces
  with no active work are deleted. `workspace_store::reap_expired_report` returns the deleted
  count with the kept ids and reasons; `reap_expired` keeps its count-only signature. (#332)
- Opening, importing, editing, fetching or merging a workspace sends Postgres only the file contents it
  does not have yet. Every content was sent before and then dropped, so opening a large repository took
  minutes although nearly all of it was stored already. (#323)
- `409 idempotency_in_flight` is `retryable: true` with `Retry-After`, also as an MCP tool error: wait
  and send the same request with the same key again. Every other conflict stays not retryable. (#323)
- GitHub list answers no longer exceed what an agent's client accepts. `actions_runs_list`,
  `pulls_checks` and `commits_checks` return the fields of a run or check without the nested
  repository, app, commit and pull request objects; the link of a check is `url`. `pulls_list` names
  the head and base repository instead of repeating them. `actions_runs_get` and `pulls_get` still
  return everything. (#323)
- Commit messages are cut to 256 bytes, with `message_truncated: true`, in commit lists and in the
  answers of commit, fetch, merge and rebase. `git.status` returns the whole message of the head, and
  `commits_get` that of any commit on GitHub. (#323)
- `git.fetch` into another branch, `git.status` of another branch and the branch list no longer call
  the files modified because that branch differs: `dirty` and `working_tree` describe the checked-out
  branch. (#323)
- Cancelling a dev-container command, and reading the state of a background one, treat a process group
  as gone when every thread of its processes is dead, zombies included. Where PID 1 does not reap
  orphans, a cancel waited five seconds and answered `process_group_gone: false`.
- The throwaway Postgres of a job starts whatever the length of its scratch path: it no longer opens a
  Unix socket, whose path is limited to 107 bytes.
- An npm workspace upgrade no longer takes a transitive copy in a member's own `node_modules` for the
  member's direct version. A member whose copy the lockfile lacks is shown as `unknown`.
- `coding-runner --work-dir <dir>` runs a job outside `/tmp`; it refuses `/`, a relative path and a
  symbolic link. The service's own tests use it: they
  emptied `/tmp/src`, which in a coding job is the checkout under test.
- `POST /api/git/merge` and `/rebase` no longer report a conflict for a text file that both sides
  changed on different lines. It was listed with empty `hunks`, although its content was already merged,
  and `continue` asked for another change to it. A file that both sides added with different modes
  becomes executable; git reports a conflict there.
- `CODING_WORKER_CONCURRENCY` caps heavy jobs over all workers. A new worker no longer starts a second
  compile while the Pod of a dead worker's job still runs: it takes that job over first. A lapsed
  job that is cancelled or out of attempts ends only after its Pod is deleted.
- GitHub gateway answers no longer describe a fork outside the allowlist. The repository objects of
  pull requests, workflow runs and check runs (`head.repo`, `base.repo`, `head_repository`) are null
  unless the repository is on `CODING_SOURCE_REPOS` or is the requested one.
- A retry that adopts a Pod which is still running publishes the source archive again. The Pod could
  not fetch its source from the dead worker, and the job ended in `source_unavailable`.
- Every attempt of a job runs on the workspace revision of its first attempt, so a verdict is no
  longer reported for a revision the Pod did not see.
- `bash +c "<shell>"` is refused as a `command` job, like `bash -c`.
- Output of a background process can no longer break the result line of a finished job.
- A GitHub installation token of the form `ghs_<app id>_<JWT>` is removed from runner logs. Runner and
  Actions logs now share one list of token shapes.
- A log that is cut loses its first partial line and the rest of an open private key block, which
  the redaction could not recognise. `truncated` is `null` when a log does not show its beginning.
- A mutating `command` job that changed more than 64 files or 96 KiB failed, because the worker gave
  it no artifact upload.
- GitHub gateway issue operations no longer reach another repository through a link. A transferred
  issue was followed to its new repository, for reads and writes; it is now `github_not_found`.
  Issue documents leave out a parent in another repository and GitHub's sub-issue totals.
- GitHub gateway `code_search` accepted a caller's own `repo:`, `org:` and `user:` qualifiers and
  returned GitHub's unfiltered `total_count`, which could count matches in repositories outside the
  allowlist. It now accepts only narrowing qualifiers, and `total_count` is null unless the page
  shows that it counts the requested repository. Unquoted text with a colon or parentheses is
  refused; quote it.
- A push or delivery no longer undoes commits the workspace did not take in. `git.branch` `switch`
  now checks the branch's files out instead of moving a pointer, a restore no longer counts as
  having the merged work, and a commit on older files is refused (`commit_undoes_upstream`).
- Commit, push and delivery are refused during an unfinished merge or rebase
  (`operation_in_progress`), and a merge or rebase on a branch that is not checked out is refused
  (`branch_not_checked_out`).
- A restore is refused during a merge or rebase, `git.continue` refuses files that do not continue
  the conflicted ones (`conflict_files_replaced`), and files of an unfinished merge or rebase are not
  committed or delivered after an abort (`unresolved_conflict`).
- Commits that were removed from a remote branch are not brought back by the next push or delivery
  (`remote_branch_rewound`, `output_branch_rewound`), also when the workspace only opened or fetched
  them, when the branch was deleted, and when the last head seen there is a commit the workspace does
  not store (after a failed fetch, an import or a delivery).
- Ref names must be valid for git everywhere. `./main` passed the protected-branch check and reached
  the default branch, because a URL turns it into `main`.
- A merge, rebase, switch or fetch that overlaps with another change of the workspace is refused
  instead of dropping it (`branch_moved`, `revision_conflict`).
- An import is compared with its commit's tree. When files are missing or rewritten (submodules,
  `export-ignore`, `export-subst`, skipped entries), push and delivery are refused with the paths.
  `POST /api/workspaces` returns `skipped`, and it and the workspace status return `import_check`.
- `github_op` never delivers to a protected or default branch (`output_branch_protected`). An upload
  or inline delivery over an existing branch needs `expected_head`, unless the branch head is this
  service's own last delivery. A base that was merged into the workspace is no longer
  `workspace_base_stale`.
- A line of only `=======` in a resolved file no longer counts as an unresolved conflict.
- `POST /api/git/fetch` keeps the fetched commit's real SHA and parents, so a merge or rebase onto
  it can be pushed as a fast-forward. It used to record a synthetic commit, and a push was refused
  for good once the remote branch had moved, for example after a branch claim. A fetch no longer
  replaces the files of a branch that diverged or has uncommitted changes: it reports
  `relation: diverged` with `merge_required`, or refuses with `workspace_git_dirty`.
- A fetch into a branch that is not checked out no longer advances the base a delivery compares
  with, which let a delivery revert the upstream change.
- A `github_op` delivery onto an existing branch adds a commit on top of its head. It used to
  replace the branch with one commit on the base, dropping the claim marker and earlier commits.
  A file changed on both sides is refused (`output_branch_conflict`), a branch that moved meanwhile
  too (`output_branch_moved`), and a repeated delivery creates no new commit.
- `allow_moved_base` no longer refuses a delivery because upstream changed a file the workspace
  carries but did not change.
- `POST /api/git/diff` compares content hashes and loads only the changed files that `paths`
  selects, in bounded batches, instead of both whole trees.
- Workspace merge, rebase, continue and abort load only the files changed on both sides instead of
  three whole trees.
- A worker rollout no longer restarts a running job. A started runner Pod is adopted when it carries
  no spec fingerprint or only the runner image changed; it is still replaced when its spec differs.
  The image is recorded in its own annotation, `coding.io/runner-image`.
- `branches_claim` signs off its marker commit. The `Signed-off-by` trailer names the author GitHub
  recorded for the commit, so a lane claimed over MCP passes a DCO check; without a usable author
  no branch is created. An optional `message` replaces `lane: start`.
- `dependency_upgrade` with `mode: "latest"` handles renamed Cargo dependencies, no longer calls a
  direct dependency current because a transitive one is locked at a newer version, and fails when a
  constraint is written in a form it cannot rewrite instead of reporting it as upgraded.
- A named Rust upgrade works when the crate is locked at several versions: it is passed to
  `cargo update` as `name@version` for the version the direct dependency uses.
- MCP `run_upgrade` and the `job.dependency_upgrade` action accept `ecosystem`.
- npm and pnpm `dependency_upgrade` lookups and `mode: "latest"` work: the locked tree is installed
  first, so `current`, dev dependencies and workspace members are reported. An npm workspace package
  used by several members is no longer skipped, pnpm and bun cover members, and a bun project that
  is up to date no longer fails.
- `dependency_upgrade` with `packages` reports each package in its own check: `bumped`, `no_change`
  with the current version and the reason, or failed. A package that is not a direct dependency, is
  replaced in `go.mod`, or did not move without a confirmed reason fails the job, and no files are
  returned.
- The Python `dependency_upgrade` lookup covers dependencies that apply only to other platforms.
- A package name or version starting with `-`, and a constraint carrying an option, is refused: it
  reached the package manager as a flag, so `--latest` rewrote versions.
- `POST /api/packages/upgrade/in-range` sends `ecosystem` to the runner only when the caller names
  one or the workspace has several.
- `POST /api/packages/add` and `/replace` refuse a hash-pinned requirements file instead of writing
  a requirement without a hash.
- `POST /api/packages/remove` removes a requirement together with its `--hash` and other continued
  lines, and package status no longer shows those as part of the constraint.
- `POST /api/packages/upgrade/major` and `/cve` edit packages that live in different manifests; that
  request used to answer `no_change`.
- A workspace import no longer reports `404 workspace_git_not_found` when GitHub is rate limiting,
  down or refusing access. 404 now means GitHub said the repository or ref does not exist; a rate
  limit (429 or 503), a GitHub 5xx or a transport failure (502) is a retryable
  `workspace_git_unavailable` that passes GitHub's `Retry-After` on (header and
  `details.retry_after_seconds`); a refused access is `403 github_permission_denied`.
  An outage at the GitHub App token request is reported the same way, and a branch name with `#`
  or `%` is encoded in the lookup instead of asking GitHub about another ref.
- A job that failed with a retryable error waits before its next attempt: 5 s, then 20 s, then up to
  60 s, or as long as the error's `retry_after_seconds` asks within that minute. It was claimed
  again at once, so a short outage could spend all three attempts within seconds. The `retrying`
  event carries `retry_in_seconds`.
- A worker restart no longer fails a workspace job whose Pod had not fetched its source yet. The
  next worker serves the same archive to that Pod again; if it cannot, the job ends the attempt
  with the retryable `source_unavailable` and is requeued once. Before any requeue the worker now
  waits until the old Pod is gone, so the retry cannot attach to it and read its old result.
- The answer to a source fetch the relay cannot serve no longer contains the worker's address.
- The worker's blob cache removes blobs that were not used for three days
  (`CODING_WORKER_BLOB_CACHE_MAX_AGE_SECONDS`), so deleted source does not stay on its disk.
- A keyed workspace request whose client disconnects in the instant its `Idempotency-Key` claim is
  committed still runs. The work was lost and the key stayed in flight until the claim went stale.
- Workspace search no longer matches on the async runtime, where one expensive regular expression
  could stall the API: it matches on blocking threads, two batches at a time, and checks its time
  budget within a file. The filter step in Postgres runs under a 5 s statement timeout. A search
  that hits a limit reports `database_timeout`, `busy` or `line_too_long` besides `max_results`
  and `time_budget`. A regular expression may compile to at most 1 MiB (was 10 MiB).
- Partly loaded workspace trees no longer keep files that turn out not to be text, nor copy a
  shared blob into paths nobody reads. A request that needs more than 96 MiB of contents, or reads
  more than 256 MiB to find text, is refused with `413 workspace_selection_too_large`.
- Dev-container `open` and `dev-env resolve` at a historical revision no longer fail with
  `tree_load_failed` on a workspace whose files include two identical files. Workspace blobs
  are content-addressed, so two files with the same content share one `sha256`; the revision
  tree loader consumed the shared blob for the first file (`blobs.remove`) and then reported
  the blob missing for the second. Live 2026-12-25 on a fresh import of `nonagenticai/care-bus-agents`
  (`web/src/lib/api/fixtures/procedure_published.json` and `procedure_version.json` are
  byte-identical). Both loaders now share `workspace_store::tree_from_files`, which clones a
  blob only for a hash more than one file uses.
- Ecosystem detection for dev environments now resolves the deployment's configured built-in
  profile image (`CODING_DEV_ENV_IMAGE`, falling back to `CODING_RUNNER_IMAGE` — the
  digest-pinned runner image that carries every profile's toolchain). Previously it named a
  synthetic `ghcr.io/nonagenticai/coding-profile-<profile>@sha256:<hash>` reference that does
  not exist in any registry, so `dev-env open` on any repository without `.coding/dev-env.json`
  failed with an `ImagePullBackOff` Pod (`dev_container_unavailable`, measured 2026-12-25). With
  neither variable set, detection now fails closed with `dev_env_not_defined`.
- A dev container's shell keeps the image's toolchain `PATH`. The keep-alive init writes
  `~/.profile`/`~/.bashrc` re-exporting the image `PATH`, because Debian's `/etc/profile` resets
  `PATH` for every login shell and `bash -lc` dropped `/opt/cargo/bin`, `/usr/local/go/bin`,
  `/opt/java/openjdk/bin`, `/opt/maven/bin`, `/opt/gradle/bin` and `/usr/lib/postgresql/19/bin`
  (`cargo: command not found`, measured 2026-12-25). The init also writes `~/.gitconfig` with
  `safe.directory = /workspace`: the workspace emptyDir is owned by `root:<fsGroup>` so git
  answered `fatal: detected dubious ownership in repository at '/workspace'` for every command.

### Changed

- A job that only reads a workspace runs on the revision it was submitted with, also when the
  workspace is edited while it waits. Jobs whose result goes back to the workspace keep the
  conflict, and a pinned one now fails while still queued instead of after the wait (#337).
- Everything that reads `.feature` files, such as `POST /api/workspaces/traceability`, uses one
  Gherkin reader (#331), so results on the same files can differ: scenarios written as `Example:`
  are found, tags on a `Rule` apply to its scenarios, tags on an `Examples` block no longer end up
  on the next scenario, and lines inside a doc string are no longer read as steps, tags or
  scenarios. Dutch keywords are read in a file with `# language: nl`.
- `POST /api/workspaces/blob` and `workspace_blob` return 64 KiB when no `length` is given (was
  512 KiB); `truncated` and `next_offset` say how to continue.
- Workspace search and `grep` accept `context_lines` up to 20 (was 5). Above 5, `max_results` must
  keep hits and context within 5,500 lines.
- A job on a workspace no longer moves the whole tree every time. The worker keeps workspace blobs
  in a size-bounded, hash-verified disk cache per tenant and reads only missing ones from Postgres,
  reads the tree without holding the blob-GC advisory lock or blocking edits, and serves the packed
  archive to the runner through the API from memory instead of storing it in Postgres, with the
  stored transport as the fallback (`CODING_WORKER_BLOB_CACHE_BYTES`,
  `CODING_WORKER_BLOB_CACHE_DIR`, `CODING_WORKER_RELAY_BYTES`).
- API calls that need the path list, one file or a bounded selection of a workspace no longer load
  every file's contents: workspace analyses, validation, projects, packages, security, testing
  discovery and quality load the file list first and then only what they read. Contents are reused
  between calls and revisions, per tenant, within `CODING_API_CONTENT_CACHE_MB` (default 256).
- The shared workspace/archive size caps in `src/limits.rs` are raised so a large repository
  (measured on `nonagenticai/conveyor`: 28,583 files, 534.9 MiB uncompressed, ~111 MiB gzip)
  can be imported as a workspace: compressed archive 32 MiB → 256 MiB, uncompressed 128 MiB →
  1 GiB, per-file 8 MiB → 32 MiB, workspace total 128 MiB → 1 GiB, workspace request body
  16 MiB → 48 MiB (one 32 MiB file base64-inflated plus envelope). `MAX_ENTRIES` stays 100 000.
  The `/mcp` body cap rises 2 MiB → 50 MiB (workspace request cap plus JSON-RPC slack), the web
  console proxy body cap 34 MiB → 258 MiB (256 MiB gzip archive plus slack), and the upload
  read/client timeouts scale with the larger archive (server 180 s → 1200 s, CLI 300 s → 1500 s).
- Dev-container `open` and `reopen` are now asynchronous, matching `session.open`: the row moves
  to `starting` and the response returns that view at once; a detached task prepares the
  checkout, creates the Pod, waits for it to run (up to 480 s — a cold runner-image pull measured
  3m32s on mf1, 2026-12-25) and materialises the checkout, then marks the row `running` or tears
  the Pod down and marks it `failed`. Callers poll `POST /api/dev-envs/status` until `state`
  reads `running` or `failed`; `exec`/`sync`/services still refuse a non-running container with
  `409 dev_container_not_running`. Calling `open` while a start is in flight returns the current
  `starting` view without starting a second Pod. A 5 s heartbeat keeps the row's `updated_at`
  fresh; a `starting` row silent for 120 s is reaped as `opening_timeout`, and a late completion
  never overwrites a row that was closed or reaped meanwhile.
- The worker's reaper now sweeps dev containers on every tick (expired idle/max-lifetime rows,
  abandoned `starting` rows and unverified teardowns), like it already does for interactive
  sessions. Dev-container Pods carry `coding.io/dev-env`, not `coding.io/job`, so the job-Pod
  reaper never saw them and an idle container held its kata VM until someone called
  `POST /api/dev-envs/reap`.
- Interactive session open is asynchronous: `POST /api/sessions/open` (and the `session.open`
  action) answers `201` immediately with the row in `opening` state; a detached task waits for
  the Pod (up to 480 s, covering a cold runner-image pull), materialises the pinned workspace
  tree and marks the row `open`, or tears the Pod down and marks it `failed`. Callers poll
  `POST /api/sessions/status` until `open` or `failed`; `exec`/services/sync still refuse an
  `opening` session with `409 session_opening`. The TTL clock starts when the session becomes
  `open` (a slow cold start no longer eats the TTL), an `opening` row no longer expires by
  `expires_at`, a live open refreshes a 5 s `updated_at` heartbeat, and the reaper treats an
  `opening` row whose heartbeat is older than 120 s as an abandoned start. `mark_failed` never
  overwrites a row already `closed` or `expired`.
- The worker now sweeps interactive sessions on its reaper tick (expired `open` sessions,
  heartbeat-stale `opening` rows, `failed`/`expired` rows with unverified teardown). Session
  Pods are labelled `coding.io/session`, not `coding.io/job`, so the job-Pod reaper never
  saw them and an expired session Pod lived until someone called `session.reap`.
- The runner image build (`runner-image.yml`) uses Buildx with a GHCR registry cache
  (`coding-runner:buildcache`, `mode=max`) instead of a cold classic `docker build`. The cache
  halves the build (measured 12m35s → 6m14s on consecutive `main` builds, 2026-12-24: the
  unchanged toolchain stages are cache hits instead of re-downloaded and re-installed). It
  does **not** shrink the node pull: the cache-hit stages are re-exported with new layer
  digests (32 of 46 layers, 1.45 GB, still differ between consecutive images), so a kata node
  still pulls the full image after every `main` merge. The session open path no longer waits
  on that pull — it is asynchronous and the completion wait is 480 s (cold pull measured
  190 s live on mf1). A two-image split (a rarely rebuilt toolchain base, the per-merge image
  adding only the `coding-runner` binary) is the follow-up that would make the node pull small.
- The check path: snapshot collection moves each git blob out of the collector's map instead of
  cloning it (peak RSS on `index`/`HEAD` snapshots 137 → 79 MiB on the 942-file corpus); the client
  polls at 250 ms for the first 10 s and the worker polls a running Pod at 500 ms, so a finished
  check is noticed in ~0.4 s rather than ~2 s.
- The pre-push hook packs and uploads the snapshot once and runs `build` then `test` against that
  one source; it used to pack and upload the identical archive twice.
- Rust toolchain 1.99.0 → 1.100.0 in `rust-toolchain.toml` and both Dockerfiles' `ARG
  RUST_TOOLCHAIN`, matching the estate's other Rust services. No behaviour change.

### Added

- MCP tool-surface filter: `CODING_MCP_TOOLS` (default `all`; `fixed` = the 52 fixed tools;
  or comma-separated `fixed`/action-group tokens) narrows `tools/list` and refuses
  `tools/call` for a tool outside the filter; the HTTP header `X-Coding-Mcp-Tools` overrides
  it per request. The full surface is 377 definitions (52 fixed + 325 generated, ~395 KB,
  ~99k tokens); `fixed` is ~38 KB (~9k tokens). An unknown token is a startup error
  (`coding serve`), a refused
  connection (stdio adapter) or `400 -32602` (header).
- `CODING_RUNNER_CARGO_JOBS` (worker env, 1..=8, unset = 1): forwards a cargo compile-job count
  to the runner Pod, which sets `CARGO_BUILD_JOBS` from it (default stays 1; no behaviour
  change unless the worker sets it). Enables the `coding-kata-large` experiment to raise
  compile parallelism above one without changing the runner image contract.
- Remote Streamable HTTP MCP endpoint: `coding serve` mounts `POST /mcp`, exposed as
  `https://api.nonagentic.ai/coding/mcp`, behind `CODING_MCP_HTTP` (default off; off answers 404
  on every method). It speaks JSON-RPC 2.0 over `application/json` with protocol `2026-07-28` and
  the SEP-2663 tasks extension (`io.modelcontextprotocol/tasks`), is stateless (no session id, no
  GET SSE stream), shares the stdio adapter's tool surface, and keeps tenant-scoped state in
  Postgres (`migrations/0013_mcp_http_state.sql`) so replicas need no session affinity. The edge
  requires a `coding` licence bearer and injects `X-Tenant-Id`; `CODING_MCP_HTTP_URL` overrides
  the loopback base URL (`CODING_MCP_POLL_MS`, `CODING_MCP_TASKS` and `CODING_MCP_TASK_TTL_MS`
  apply as for stdio). The `coding-mcp` stdio adapter is unchanged. See `docs/MCP.md`.
- Web console at `https://coding.nonagentic.ai` (`web/`): a SvelteKit 3 app that signs in through
  Keycloak (portal realm, confidential client `coding-web`, Authorization Code + PKCE handled
  server-side by the BFF). The token pair lives in an AES-256-GCM encrypted `httpOnly` session
  cookie (v2 envelope), access tokens refresh server-side, logout ends the Keycloak session, and
  the BFF forwards the Keycloak access token as Bearer to `https://api.nonagentic.ai/coding`
  where edge JWT mode resolves `tenant_id` + the active coding licence (granted via
  portal.nonagentic.ai). Licence-token paste login is gone; `GET /healthz` is the unauthenticated
  probe. The console proxies the coding API server-side through same-origin `/api/[...rest]`
  with no CORS and provides `/login`, `/`, `/jobs`, `/jobs/[id]` and `/access`. Keycloak gates
  only the browser console: the REST API, `POST /coding/mcp` (MCP clients use licence bearer
  tokens and do not need Keycloak), `coding-mcp` stdio, CLI `CODING_TOKEN`, CI
  `CODING_GATE_TOKEN`, Claude Code/claude-fleet skills and git hooks keep licence-bearer auth.
  Configured by `SESSION_SECRET`, `KEYCLOAK_CLIENT_SECRET`,
  `ORIGIN`, `CODING_UPSTREAM`, `PUBLIC_KEYCLOAK_URL`, `PUBLIC_KEYCLOAK_REALM`,
  `PUBLIC_KEYCLOAK_CLIENT_ID` and `KEYCLOAK_SCOPES`; see `docs/ARCHITECTURE.md`.
- Task-first jobs UI at `/jobs` and readable results at `/jobs/[id]`: capability-driven presets
  (Find duplicate code → `analyze` families `["duplication"]`, Full static analysis, Security &
  dependency scan, Run tests, Lint, Build, Check, plus Other job kind), sources as archive
  upload, browser folder packing with visible/editable default exclusions and enforced limits,
  allowlisted git (private repos use folder pack/archive upload because the allowlist is only
  `nonagenticai/*` and `conveyor-coding/*`), inline files or workspace id. A live "What will be
  scanned" panel shows languages, fixed exclusions, fixed thresholds, caps and source limits; the
  request preview is live JSON with a rotating idempotency key; invalid input lists every blocking
  reason and 400/402/403/404/409/413/422/429/5xx errors map to actionable callouts that preserve
  the draft. Results render duplication KPIs (files, LOC, clusters, duplicated lines), cluster
  kind/language/similarity/tokens/lines and `path:start–end` locations with symbols, truncation
  warnings with raw JSON still available, other analysis families and checks.
- `GET /api/capabilities` gains additive fields for task-facing clients: `analyze_families`
  (description, result key, supported ecosystems, fixed thresholds and caps), `scan_checks`
  (`secret`, `dependencies`, `iac`), `sources` (kinds, upload/inline limits, git enabled/host/
  allowlist-only), `presets`, and per-kind `title`/`description`/`source_kinds`/
  `requires_source` on `analyze` and `scan`.
- `analyze` gains the `duplication` family (`analysis:duplication`): deterministic, bounded
  exact/normalized/near clone detection over tree-sitter function/container units and
  normalized-token shingles (Rust, Python, JavaScript, TypeScript, Go, C/C++, Java, C#), with
  excluded generated/snapshot/locale/minified paths, per-cluster locations/symbols/token/line size
  and similarity, true cluster counts, and a deduplicated line-based duplicated-line estimate.
  Duplication clusters now join the analyze summary findings count and surface truncation in
  `summary`; oversized results stay inside the 192 KiB result-line budget by clipping duplication
  detail (locations, then clusters) with `truncated: true` while keeping the counts.
- `input.options.test_filter` restricts a `test`/`check` run to matching tests (a nextest filter
  expression on the Rust test step, a pytest `-k` expression on the Python one) and skips Rust
  doctests when set; gated on the runner image's `CODING_RUNNER_TEST_FILTER` flag.
- `dependency_upgrade` with `input.upgrade {apply: true, packages?}` rewrites the lockfile within
  the manifest's constraints (`cargo update`, `uv lock --upgrade`) and returns the changed files
  gzip+base64 in `result.files`; gated on the runner image's `CODING_RUNNER_MUTATE` flag.
- `format` and `lock` job kinds: a formatter (`cargo fmt`, `ruff format`) and a lockfile
  resolver (`cargo update`, `uv lock`) that return every changed file gzip+base64 in
  `result.files` for the caller to apply to a workspace. Gated on the runner image's
  `CODING_RUNNER_MUTATE` flag.
- `GET /docs/openapi.json` serves the same unauthenticated OpenAPI document as
  `GET /api/openapi.json` (one handler, two paths), so callers fetching the spec from the docs
  location get JSON without a bearer. ARCHITECTURE's HTTP surface also drops the invented
  `/ready` route (the real one is `/api/health/ready`).
- `kind: repo_create` creates a GitHub repository with `auto_init: true` in an organisation
  listed in `CODING_CREATE_ORGS` (separate from `CODING_OUTPUT_REPOS`) and returns `{repo, url,
  default_branch, commit}`; worker-side, no Pod.
- Workspace-backed jobs: `source: {kind: workspace, id}` snapshots the workspace's current
  revision into the upload transport at claim time and reports `workspaces: [{id, revision}]` on
  the result — no runner-image change. New `kind: evaluate` trials `input.evaluate.changes`
  against a workspace without persisting them, runs the profile's check plan, and returns the
  trial `diff` and `changes`; `expected_revision` refuses a stale base. `github_op` accepts a
  workspace source as a full-tree sync (only changed files uploaded, `sha: null` deletions) and
  gains `output.branch`, `output.commit_message` and `output.draft`; the `JobKind::GithubOp`
  doc now matches what it does. Top-level `workspace_id`/`workspace` on job create are removed
  (one way to say it: the workspace source). `parity_schema`/`parity_behaviour`/`parity_perf`
  are refused at create (`400 unsupported_job_kind`) until implemented. The worker reaps
  untouched workspaces after `CODING_WORKSPACE_RETENTION_SECONDS` (default 7 days).
- `POST /api/workspaces/symbols`: tree-sitter outline of Rust and Python workspace files
  (functions/methods/types/impls/classes with name, parent, line range and signature) plus
  imports.
- Workspaces: durable, revisioned, tenant-scoped working trees with `POST /api/workspaces`
  (create empty / from upload / from an allowlisted GitHub repo), `/status`, `/tree`, `/read`
  (single or batch, line ranges), `/search` (literal or regex, globs, context), `/apply`
  (atomic batch of `write`, `edit`, `patch`, `delete`, `move` with optimistic revision
  checking), and `/diff` against the base snapshot. Stored in Postgres (migration 0005);
  migration drops the unused placeholder `workspaces` table. `POST /api/workspaces/import`
  merges a second upload/GitHub source into a workspace (optional `prefix`, `include`/`exclude`
  globs, `replace`, `expected_revision`). `create`/`apply`/`import` honour an `Idempotency-Key`
  header (migration 0006). Repository allowlists are split: `CODING_SOURCE_REPOS` for reads and
  `CODING_OUTPUT_REPOS` for deliveries, both accepting `owner/*` patterns.
- `kind: scan` really scans: betterleaks over any tree (the repository's own config, else the
  image's fleet rules, with the config's sha256 on the check) plus a manifest-driven dependency
  audit (cargo-audit for `Cargo.lock`, pip-audit for Python). `kind: analyze` detects the tree's
  language and runs clippy or ruff's flake8-bandit rules. Findings are bounded and redacted on
  `result.checks[].findings`.
- `input.options.skip_doc_tests` and `coding check --skip-doc-tests`: the Rust check/test plan
  without the doctest step, for a cold 900 s deadline.
- Four report kinds and two scanner extensions: `crate_map`, `dependency_upgrade`, `sbom` (syft,
  `CycloneDX`) and `image_scan` (trivy, OS packages, public images only) answer as real reports;
  `scan` adds an `iac` check (`trivy config`) and a `trivy fs` fallback for lockfiles with no
  native auditor, and `analyze` runs semgrep with the pinned community ruleset for
  TypeScript/JavaScript, Go, Java, Ruby, PHP, C# and C. Each report kind is refused before a Pod
  unless the worker's runner image carries it (`CODING_RUNNER_CRATE_MAP`,
  `CODING_RUNNER_DEPENDENCY_UPGRADE`, `CODING_RUNNER_SBOM`, `CODING_RUNNER_IMAGE_SCAN`).

### Changed

- A job row now carries the runner's verdict: `unsupported` and `timed_out` are terminal
  non-passes, and a failing check stores `failed`. Previously every runner result stored
  `succeeded`, so a job that never ran (or timed out) read green to any consumer keying on status.

- `coding check --gates <kinds>`: run several job kinds against one uploaded snapshot, in order.
  A failed check stops the later gates and prints them as not run; the pre-push hook uses
  `--gates build,test`.

- `docs/ARCHITECTURE.md` and `docs/RUNBOOK.md`: the job lifecycle, the closed contract, the
  sandbox, failure classes, deployment and the local gate in one place.

- Multi-source jobs: `input.sources` carries 1–8 named sources, each with its own toolchain
  profile. Each is materialised under `/tmp/sources/<name>` and its plan runs against it in the
  same Pod, against the same throwaway PostgreSQL/Redis — one run that checks a Rust target and
  its pinned Python sources together. Checks name their source and the result lists `sources[]`;
  a single-source job keeps its exact old wire shape. The worker refuses a `sources` job before a
  Pod unless `CODING_RUNNER_MULTI_SOURCE` enables it, and checks every named source's profile.

### Fixed

- MCP `initialize` no longer answers a legacy protocol proposal with the modern revision. A client
  proposing a revision the server does not serve — or proposing none — is a legacy peer, and
  replying `2026-07-28` made it reject the handshake ("Server's protocol version is not
  supported"); that is what a Claude Code session registered against
  `https://api.nonagentic.ai/coding/mcp` hit after probing `server/discover`, getting `-32601` and
  falling back to `initialize`. The fallback is now the highest served revision strictly below
  `2026-07-28` rather than the latest, and `2025-11-25` is served. The tasks extension stays gated
  to `2026-07-28`, so a legacy-negotiated session advertises no tasks capability.
- The GitHub App's installation token could be attached to a URL whose real host was not
  github.com (`https://github.com:443@evil.example/…` passed the guard); it now parses the URL and
  requires https, the exact host, no userinfo and the default port.
- `github_op` delivery: request timeouts (a stalled connection could hold a worker slot for the
  whole job timeout), blob uploads in parallel bounded chunks instead of one serial round trip per
  file, bounded retries honouring `Retry-After`, and a lease retry now reuses the job's branch and
  open PR instead of creating a `-2` branch and a duplicate PR.
- Runner startup is bounded: a Pod stuck in image pull or scheduling fails fast as retryable
  infrastructure, a slow pull no longer consumes the job's own budget, and Postgres/Redis startup
  and sccache stats are bounded by the job deadline and SIGTERM.
- The worker abandons a job when its lease is lost instead of continuing to duplicate work; a
  cancel landing during the lease sweep is cancelled instead of stranded `queued`; a failed log
  read after a successful Pod is retryable infrastructure, not `runner_failed`.
- `parity_openapi` bounds `$ref` expansion (a depth-31 diamond could exhaust a 2 GiB Pod), merges
  3.1 `$ref` siblings instead of dropping them, and caps differences and extras while building the
  report.
- The client retries a write only when the connection was never established and sends an
  idempotency key with a job create, so a lost response cannot duplicate an upload or a Pod.
- Archive validation and hashing run off the async reactor, and an upload's body read is bounded at
  180 s so a client cannot hold both upload slots forever.
- The Python profile's `ty` step checks `src` (the archetype's scope), not the whole project. A
  whole-project check reports diagnostics in `tests/` that CI never sees and blocked a push the
  estate's CI would accept.
- A runner Pod that exited 0 without writing its result line used to be reported as a successful
  job (`{"exit":"succeeded"}`) with no verdict at all — a gate that passes when its verdict is
  missing. It is now a non-retryable `runner_failed`. The runner also bounds its own result line
  (192 KiB, output tails dropped with a marker) so a job with several dozen checks cannot be cut
  by the worker's 256 KiB log read.
- The source reaper now also sees upload ids referenced from a job's `sources` list, so a queued
  multi-source job cannot have its archive reaped under it.
- A multi-source job's step failures (timeout, cancel, a service that will not start or dies, a
  step that cannot start) name the source they happened in, and every upload id in `sources[]` is
  ownership-checked at create time (404), not left for the worker to discover after a 202.

### Added (earlier unreleased work)

- Language profiles: a job names the toolchain (`rust` or `python`) in its input, and the runner
  executes that profile's compiled-in plan in the same Pod. `rust` is the default and is omitted
  from the wire, so existing callers are unchanged.
- The Python profile mirrors the estate's Python CI: `uv lock --check`, `uv sync --all-extras
  --locked`, `ruff check`, `ruff format --check`, `ty check`, `pytest`. The test step also
  exports `DATABASE_URL` (psycopg spelling) and `REDIS_HOST`/`REDIS_PORT` beside the existing
  `TEST_DATABASE_URL`/`TEST_REDIS_URL`.
- `coding check --profile auto|rust|python`: `auto` detects the toolchain from the packed tree and
  refuses an ambiguous or unsupported layout with exit 2 before uploading anything.
- The runner image carries uv 0.13.7 and one read-only CPython 3.14; `CODING_RUNNER_PROFILES`
  (default `rust`) lists what the worker's image can execute, and a job naming anything else is
  refused before a Pod is created.

