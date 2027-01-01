# coding — architecture

One Rust crate, three faces:

| binary | run as | what it is |
|---|---|---|
| `coding` | `coding serve` | the HTTP API (2 replicas); also `POST /mcp` when `CODING_MCP_HTTP` is enabled |
| `coding` | `coding worker` | the queue consumer that runs one kata Pod per job (1 replica) |
| `coding` | `coding check` / `coding hook install` | the developer client and its git hooks |
| `coding` | `coding actions list\|show`, `coding action <id>` | catalog-driven CLI: browses `GET /api/actions`, builds through `POST /api/actions/build`, invokes the built endpoint (`src/client/actions.rs`; see `docs/MCP.md`) |
| `coding` | `coding mcp-hook` | fail-closed Claude Code PreToolUse hook: allows only `mcp__coding__*` |
| `coding-mcp` | stdio MCP server | local adapter over the coding HTTP API; journal only, no content/tokens |
| `coding-runner` | Pod ENTRYPOINT | the in-Pod executor; never talks to the cluster |
| `web/` | Node 26 SvelteKit server | the browser console at `coding.nonagentic.ai`; Keycloak OIDC login, BFF proxy, no CORS |

The service's API base behind the licence gateway is `https://api.nonagentic.ai/coding`; the
edge rewrites `/coding/` to `/` and injects the trusted `X-Tenant-Id`, and a `coding` licence
bearer is required. MCP clients reach the same service through the remote Streamable HTTP
endpoint `POST https://api.nonagentic.ai/coding/mcp` (when `CODING_MCP_HTTP` is enabled) or
through the local `coding-mcp` stdio adapter (`src/mcp/`, `src/bin/coding_mcp.rs`, documented in
`docs/MCP.md`). Both transports share the protocol and tool layer (`src/mcp/protocol.rs`,
`src/mcp/tools.rs`) and expose the same tool surface, protocol `2026-07-28` and SEP-2663
`io.modelcontextprotocol/tasks` extension.

The stdio adapter is an HTTP client only: it adds no service routes, keeps an append-only
fsynced/locked journal for aliases, revisions, job ids, idempotency keys and tenant-scoped task
records (`{task_id, tenant, tool, created_at, ttl_ms, snapshot?}`, no tokens or content), and
never stores repository content or the tenant token. Stdio requests are handled concurrently
(one tokio task per request) with a single serialized stdout writer, so `ping`, `tasks/get` and
`tasks/cancel` are answered while a tool call is in flight. With `CODING_MCP_TASKS` enabled it
implements the tasks extension: task state is a projection over the durable job rows (`taskId` =
job id), and the journal task record supplies the tool name and snapshot needed to rebuild the
synchronous `CallToolResult`.

The HTTP transport (`src/routes/mcp.rs`, `src/mcp/http.rs`) is a route on `coding serve`, not a
separate binary. `POST /mcp` is raw JSON-RPC 2.0 over `application/json` (method-only `POST`:
other methods are 405; no SSE, no session DELETE, no `Mcp-Session-Id`). It is stateless and
shared across replicas through Postgres (`migrations/0013_mcp_http_state.sql`): `initialize` is a
pure negotiation, every request carries its protocol version and task capability in
`params._meta`, and the HTTP path loops back to the service's own `POST {base}/api/...` with
only `x-tenant-id` (no bearer or inbound headers forwarded; no env leakage from the stdio
configuration). Task, alias, workspace and job state lives in tenant-scoped tables
(`mcp_aliases`, `mcp_current_workspaces`, `mcp_workspace_revisions`, `mcp_deleted_workspaces`,
`mcp_jobs`, `mcp_idempotency`, `mcp_tasks`) holding identifiers only. Off by default: with
`CODING_MCP_HTTP` unset the route answers 404 on every method and the rest of the API is
unchanged. `CODING_MCP_HTTP_URL` overrides the loopback base URL derived from `BIND_ADDR`.

The web console (`web/`) is a Kit 3 / Svelte 5 SvelteKit app served at
`https://coding.nonagentic.ai` and built as its own Node 26 container image. It signs in through
Keycloak's portal realm as the confidential client `coding-web` (Authorization Code + PKCE
server-side, sealed httpOnly session cookie, server-side refresh, Keycloak end-session logout).
Every browser call goes to same-origin `/api/[...rest]`, a server-side proxy that injects the
Keycloak access token as Bearer, strips browser credentials and `X-Tenant-Id`, rejects
unauthenticated requests with 401 before any upstream fetch, refuses cross-origin writes, and
adds no CORS. Required env: `ORIGIN`, `CODING_UPSTREAM` (default
`https://api.nonagentic.ai/coding`), `SESSION_SECRET` (≥ 32 chars, fail-fast),
`KEYCLOAK_CLIENT_SECRET` plus `PUBLIC_KEYCLOAK_URL`/`PUBLIC_KEYCLOAK_REALM`/
`PUBLIC_KEYCLOAK_CLIENT_ID`/`KEYCLOAK_SCOPES`. Keycloak login gates only this browser console;
the REST API, `POST /coding/mcp`, `coding-mcp`, CLI `CODING_TOKEN`, CI `CODING_GATE_TOKEN`,
Claude Code/claude-fleet skills and git hooks use licence-bearer credentials. Pages are `/login`,
`/` (redirects to `/projects`), `/projects` and `/projects/[id]/...`, `/jobs` (task-first
composer), `/jobs/[id]` (readable results) and `/access`; tokens are
never exposed to browser code.

## Job lifecycle

1. `POST /api/jobs` with `X-Tenant-Id` stores a row (tenant-scoped) and returns **202** with the
   job. Input is a closed contract (`deny_unknown_fields`): `kind`, `input`, optional
   `timeout_seconds` (1–86400), optional `idempotency_key`. A key deduplicates a live or
   succeeded job and stores a request hash (reuse for a different request is `409
   idempotency_conflict`); once a job ends non-succeeded the key may create a fresh job, and
   keys on terminal jobs are cleared after 7 days by the reaper. `POST /api/jobs/list` lists the
   tenant's jobs, newest first, with a keyset cursor and optional `kind`/`status`/`workspace_id`
   filters plus `project_id`/
   `action_id` context filters (matching `context->>'project_id'` / `context->>'action_id'`; a
   job without context never matches a context filter). `POST /api/jobs` also accepts an optional
   `context` object (`project_id`, `project_name`, `repo`, `action_id`, `workspace_id`; each a
   control-character-free string of at most 200 characters): bounded display metadata only, never
   consulted for authorization or execution, echoed on every job read and omitted from the
   response when empty (migration `0023_jobs_context.sql`, `JobContext` in `src/domain.rs`). The
   52 KiB input cap applies only to inputs serialized into a Pod spec: worker-side kinds (`github_op`,
   `repo_create`, repository reads) are exempt, and `evaluate.changes` is applied in the worker
   and bounded separately (8 MiB).
   The row also stores the job's tier (`light`, `heavy` or `wait`), classified from kind and input in
   `job_tier.rs`; an optional `tier` in the request may only make it heavier.
2. The worker claims the row in a slot of its tier: light Pods in light slots, while the node has
   memory for another one (`node_memory.rs`), heavy jobs in a general slot up to the heavy cap, and
   `ci_wait` and the GitHub calls in slots of their own. Without a configured memory floor there are
   no lanes per tier: a general slot takes any job, and a light slot only the kinds that are always
   light (`worker.rs`, `lanes`). A claim uses one attempt, except after a worker that was told to
   stop, at most 10 times for one job (see "Running jobs during a rollout" in the runbook).
   It then prepares every source (an uploaded archive gets a capability URL,
   token and sha256; a github.com git source gets one minted App installation token, reused from a
   per-process cache), and creates **one Pod per job** in `coding-runs`.
3. `coding-runner` materialises the source(s), starts a throwaway PostgreSQL 19 and Redis lazily
   (only immediately before a step that needs one), runs the compiled-in plan, and writes one
   NDJSON line: `{"coding_result": …}`. It carries no cluster credential and no docker.
4. The worker reads the result line (bounded at 192 KiB), records the verdict, deletes the Pod.
   A Pod that succeeded without a result line is `runner_failed` — never an invented pass.
   A Pod that reached `Failed` is read before the delete: the worker logs a warning and
   persists `error.details.pod_status` (terminated container reason/exitCode/startedAt/finishedAt,
   conditions, node name, pod UID) with `log_tail`; exit 255/137/143 or a kata dead-agent status
   is the retryable `runner_infrastructure` (requeued within `max_attempts`, after a delay that
   grows with each attempt: 5 s, 20 s, at most 60 s, kept in `jobs.not_before`), anything else is
   the terminal `runner_failed`. A light job that ran out of memory is `out_of_memory` instead; it is
   retried once as a heavy job, recorded in `jobs.escalation`, on the job and in its result.
   Every Pod job's log is stored as the `runner_log` artifact
   (`coding.log/1`, the last 4 MiB), whatever the verdict, also for a timeout or a cancel, and is
   fetched through `POST /api/jobs/artifacts`. The worker deletes its content after 30 days
   (`CODING_RUNNER_LOG_RETENTION_SECONDS`). `truncated` is `null` when the log does not show its
   beginning, because the kubelet returns only the newest file of a rotated log. Before any of a log is stored, private keys, provider
   tokens, URL passwords, bearer and capability tokens and secrets in an environment dump are
   replaced with `[redacted]` (`log_text.rs`); a secret with no recognisable shape or name is not;
   a failed check's `output_tail` carries the first error lines and the tail with an explicit
   truncation marker when the step wrote more than 32 KiB. An sccache wrapper failure re-runs
   the step once without the wrapper; a step that then fails is the step's own verdict, never a
   cache-failure result. A cargo registry/scratch cache failure remains an infrastructure error.
   Cache unavailability never changes the job verdict, and `result.cache` is reported only when
   the runner-owned sccache server answered its statistics query.

State is always readable at `GET /api/jobs/{id}`, `POST /api/jobs/status`, `POST /api/jobs/list`,
and the event log at `GET /api/jobs/{id}/events`; job events record `queued`, `started`,
`finished`, `failed` and `cancelled` with an `at` timestamp. A running Pod job also records
`progress` events: `phase` (the runner step that started last, `null` until one has), `log_tail`
(at most 2 KiB, redacted) and `elapsed_seconds` since this worker began to watch the Pod. The first
comes about 2 s after the Pod starts, later ones at most every 15 s and only when something changed;
a job keeps its newest 20. The job view reports
`cancel_requested`. `POST /api/jobs/{id}/cancel` deletes the Pod and marks the job, and a
worker-side kind (no Pod, including `github` and the five intelligence kinds) converges its
cancellation within one 200 ms cancel poll.

## Contracts

- `JobKind`: `test`, `lint`, `build`, `check`, `command` (one bounded, allowlisted argv — see
  below), `format` (`cargo fmt` / `ruff format`), `lock` (re-resolve `Cargo.lock` via `cargo
  update` / `uv lock`) — the mutating kinds return changed files gzip+base64 inline in
  `result.files` when small, or upload them to the job artifact transport (`POST
  /api/jobs/files/upload` with a per-job capability token) and return
  `files_artifact: {count, total_bytes, sha256}` when they exceed 64 files / 96 KiB; the caller pages them
  through `POST /api/jobs/files` (`after`/`limit`, each item decodable by workspace apply) and
  mutates nothing outside the Pod — `evaluate` (trial edits against a workspace, worker-side overlay
  + existing check plan), `scan`, `analyze`, `repo_create` (worker-side GitHub repo creation in
  a `CODING_CREATE_ORGS` organisation, no Pod), `github_op` (worker-side
  delivery, no Pod), `parity_openapi` (in-Pod document comparison), `parity_schema` (in-Pod
  per-side DB snapshot diff), `parity_behaviour` (in-Pod bounded CLI/HTTP replay), `crate_map` (a Python tree's
  direct `PyPI` dependencies mapped to Rust crates from the compiled-in table, with unknown names
  reported `unmapped` and a tree without `uv.lock` answered `unsupported`), and
  `dependency_upgrade` (direct-dependency outdated lookup: `uv tree --outdated` for a
  `uv.lock` tree, `cargo metadata` plus the crates.io sparse index for a
  `Cargo.lock` tree, `npm/pnpm outdated --json` or the `bun outdated` table for a
  JavaScript/TypeScript lockfile tree, and `go list -m -u -json all` for a `go.mod` tree; a
  manifest without a resolved lock is `unsupported` — as are C/C++, Java and C#, with an
  explicit reason — and the check fails rather than reporting an empty "current" when
  the lookup could not run; `apply: true` rewrites the lockfile within constraints or with
  `mode: "latest"` rewrites manifests and refreshes the lockfile), `sbom` (a `CycloneDX`
  catalog of the materialised tree by syft),
  `sbom_vulns` (syft then grype over the materialised tree, bounded findings), `image_scan`
  (trivy over `input.image` or the `FROM` base images of a Dockerfile tree in `input.source`),
  the code-intelligence batch kinds `graph`, `diagram`, `architecture`, `traceability` and
  `impact` (worker-side, no Pod; each returns the same document as its workspace route, plus
  `status: "succeeded"` and, for a workspace source, `workspaces`), `repo_tree` and `repo_file`
  (worker-side reads from allowlisted repositories), `ci_wait` (worker-side bounded poll of
  GitHub check runs/Actions runs; missing checks are never success), `hunt` (worker-side
  deterministic line-based bug-hunter detectors and `recheck` against a baseline job's
  fingerprints; `input.hunt` closed spec), `closure_audit` (worker-side; `snapshot` captures
  closed issues/closed PRs and marker-bearing added lines from an allowlisted repository as
  `coding.closures/1` — complete bodies up to 100k chars, comments for completed issues, closing
  links from PR title/body keywords plus GitHub's `closedByPullRequestsReferences`, pull files
  only for merged PRs closing a completed issue; named `truncated_sections` flag every cut;
  `audit` is pure over a source tree plus that snapshot, accepts an inline snapshot or a
  completed snapshot job via `snapshot_job_id`, and returns rule-set `v5`
  `coding.closure_audit/1` findings (including `closure.unfilled_dod`) with stable fingerprints
  and `confirmed`/`tracked_debt`/`unverified` classifications (v3: a `@verify` row whose
  scenario is recorded beside a pass/evidence marker in a merged closing PR body or issue
  comment is not unfilled, and promised paths resolve relative fragments, cross-top-level
  references, extension lists and DoD deletion promises; v4: promised paths also exclude
  negative-existence wording and illustrative Gherkin `Given`/`When` clauses, and
  comment/body-dependent findings are `unverified` when `comments` or `bodies` capture was
  truncated; v5: `claim.missing_path` classifies `unverified` under `comments`/`bodies`
  truncation too, and deletion/negative-existence/Gherkin suppression is clause-scoped rather
  than whole-line); a git source fetches the path
  listing plus only the contents the rules read, so a large repository is never downloaded
  whole; `recheck` compares against a baseline; no LLM and no Pod), and `contract` (in-Pod pure-Rust contract scanner,
  `input.contract {mode: check|dead_surface|flow|graphql, paths?}` (paths ≤ 100 safe relative
  paths), output schema `coding.contracts/1`). A single-source `contract` job carries the typed
  report in `result.contracts` (bounded 32 KiB); violations and warnings also become check
  findings. A multi-source `contract` job omits top-level `contracts` and keeps each source's
  bounded report on its own check's `output_tail`. `parity_perf` remains refused at create.
- `github`: worker-side (no Pod) PR feedback loop. `input.github {operation, repo, number?, ref?, base?, body?, page?, per_page?}`: reads `pr_state`, `pr_checks`, `pr_files`, `pr_comments`, `issue`, `issue_comments`, `branch`, `compare` (repo on `CODING_SOURCE_REPOS`) and comments `pr_comment`, `issue_comment` (repo on `CODING_OUTPUT_REPOS`). Lists are capped at 100 items with `next`. A comment carries a hidden `<!-- coding-job:<id> -->` marker so a lease retry returns the existing comment instead of posting twice. No merge/fork/branch write exists.
- `input.options.test_filter`: restrict a `test`/`check` run to matching tests where the
  compiled-in argv can honour it — Rust nextest/llvm-cov `-E`, Python pytest `-k`, Go `go test
  -run`, C `ctest -R`, C# `dotnet test --filter`, Java Maven `-Dtest=<filter>` and Gradle
  `--tests <filter>`; Rust doctests are skipped. JavaScript (`js`) honours `test_filter` (`bun test -t <filter>`; npm/pnpm test scripts get the
  filter after `--`). Gated
  on the runner image's `CODING_RUNNER_TEST_FILTER` flag. The runner starts throwaway
  PostgreSQL 19 and Redis lazily for `test`/`check`, but ships no S3-compatible server: a suite
  with un-ignored S3 wire tests (requiring `CONVEYOR_S3_ENDPOINT` and keys, as conveyor's
  `s3_wire` / `tool_job_storage`) fails those tests in a job Pod, because CI starts RustFS for
  them. On-demand jobs exclude them with `test_filter`, for example nextest
  `not (test(/^s3_wire::the_s3_wire_round_trips_over_http_with_sigv4$/) | test(/^s3_wire::the_job_storage_adapter_round_trips_under_the_tenant_prefix$/) | test(/^tool_job_storage::a_job_storage_round_trip_survives_a_new_process$/))`,
  or run the full suite in CI. A `command` job gets no synthetic git context: an upload or
  workspace source has no `.git` and no base tree, so `scripts/ci/gate-affected.sh` stays a
  checkout/CI gate rather than an MCP route. `input.options.paths` filters a mutating job's
  returned changed files by `prefix`/`include`/`exclude`; `input.options.result_files`
  (`inline|artifact`) keeps small results inline or forces the artifact transport.
- `input.options.coverage` (`test` only, supported profiles): run the profile's coverage-aware
  test step and return `result.coverage` — `{computed, error?, files: [{path, lines?,
  functions?, branches?}], totals: {lines?, functions?, branches?}, files_clipped}`, each metric
  `{covered, total, percent}` (percent null when total is 0). Python runs
  `uv run --with pytest-cov pytest --cov --cov-fail-under=0 --cov-report=json:…` (pytest-cov is
  injected unpinned via uv so it cannot conflict with a project's own pin; pytest-cov JSON), Rust
  `cargo llvm-cov nextest --lcov` (lcov or llvm-cov JSON parse), Go `go test -coverprofile`, JS
  `bun test --coverage` (lcov or Istanbul JSON; npm/pnpm answer explicit `computed:false`), C
  `gcovr --xml` (Cobertura XML), Java JaCoCo XML — Maven runs
  `mvn -B -Dstyle.color=never org.jacoco:jacoco-maven-plugin:0.8.12:prepare-agent test
  org.jacoco:jacoco-maven-plugin:0.8.12:report` and Gradle runs `gradle --no-daemon --init-script
  .coding-jacoco.init.gradle test jacocoTestReport` only when the build script mentions `jacoco`
  (otherwise the normal test plan runs and coverage is an explicit `computed:false`). The runner
  writes the fixed compiled-in `.coding-jacoco.init.gradle` in the source tree before the Gradle
  step and removes it afterwards; it sets `reports.xml.required = true` on `JacocoReport` tasks
  because the plugin otherwise writes only HTML. And C#
  `dotnet test --collect:XPlat Code Coverage --results-directory .coding-coverage` with the
  coverlet Cobertura XML under `.coding-coverage/`. Requested but uncomputed is always an explicit
  `computed:false` with `error`, never a silent omission. Files are capped at 500
  (`files_clipped:true`) and totals still describe every file.
- `input.options.list_tests` (`test` only, exclusive with `coverage`/`race`/`test_filter`): run the
  profile's compiled-in lister without tests, database or Redis (`cargo nextest list`,
  `pytest --collect-only -q`, `go test -list . ./...`, `ctest -N`, `dotnet test --list-tests`) and
  return bounded sorted names in `result.list_tests` (`{check, names, count, truncated, source?,
  reason?}`, cap 500) usable with `test_filter`. Multi-source jobs prefix each name with its
  source (`<source>/<test>`) and report `source` absent; a single named source reports `source`.
  JS/TS and Java are discovered statically without invoking a tool (jest/vitest test-file
  conventions; JUnit `src/test/java` classes and `@Test` methods). Makefile-only C passes validation (the C profile supports listing through
  `ctest -N`) but `test_list_plan` returns `None` for it, so the runner answers
  `status: unsupported` at run rather than at validation.
- `input.options.no_fail_fast`, `partition` and `test_threads` (`rust` profile only; `test` and
  `check`, `partition` on `test` alone; exclusive with `list_tests`): `no_fail_fast` passes
  `--no-fail-fast` to nextest and to the doctest step, so one failure no longer cancels the rest
  of the suite. `partition` (`count:M/N` or `hash:M/N`, N ≤ 64) runs one shard; doctests run in
  shard 1 only, so N jobs together equal one whole run, and a shard that selects no test fails.
  It is refused with `coverage`. The result names its shard in
  `partition` and in the summary. `test_threads` (1..=8) replaces the runner's cap of 4 concurrent
  test processes. Without them the argv is unchanged. Gated on the runner image's
  `CODING_RUNNER_TEST_RUN_OPTIONS` flag.
- `input.options.packages`, `features` and `test_targets` (`rust` profile only, one source; each at
  most 32 plain names of at most 128 bytes): limit what is **built**. `test_filter` limits only
  what runs, so on a large workspace a filtered run still compiles everything; a package run does
  not. `packages` and `features` apply to `test`, `lint`, `check` and `build` (and to an `evaluate`
  of those kinds); `test_targets` (files in `tests/`, by name) to `test` alone. They reach cargo as
  one `--package=<name>`, `--features=<a,b>` or `--test=<name>` argument each; a flag, path, glob,
  version or package URL is refused, as is a selection for any other kind or profile.
  - *Combination:* `test_filter`, `partition`, `coverage` and `list_tests` apply inside the
    selection. With a named source's `root`, cargo runs in that directory and `packages` selects
    from its workspace. Prefer `packages` at the workspace root over `root`: it keeps the
    dependency cache, which a `root` job does not have.
  - *Steps:* the formatter takes only the packages. `test_targets` leaves the doctests out, because
    cargo cannot combine them. A selection without any library has no doctests: that check is
    `unavailable` with the reason, and the suite decides the verdict.
  - *Result:* `result.build_scope {packages?, features?, test_targets?, roots?, partial, note?}` and
    the start of `summary` name what was built. **Crates that depend on the selected ones are not
    built or tested**, so a package run is never a pass for the workspace: finish with a run
    without a selection, or CI. A run limited by `root` reports its scope the same way.
  - *Names:* every package must be a member of the workspace, and every feature must belong to a
    selected package. The runner asks `cargo metadata` before the plan starts and otherwise ends
    `invalid_spec`, naming the unknown names and close matches: cargo itself would build a
    dependency by name and pass without compiling any of the workspace. A package that no
    `Cargo.toml` of a workspace or inline source defines is already refused at submission
    (`400 unknown_package`).
  - *Stored numbers:* a test run in the history carries `partial` and `build_scope`. Coverage of a
    job limited to packages or test targets is left out of the coverage metrics, and `quality/check`
    uses such a lint or test job only when the request names it; the evidence then says so. When it
    passes over a newer one, the evidence names that job as `skipped_partial`. A newer lint job
    that ended before any check is named the same way as `skipped_unchecked`.
  - Gated on `CODING_RUNNER_BUILD_SELECTION`, set on the API and on the worker. While the API's is
    off, `runner_capabilities.build_selection` is `false` and such a job is refused at submission
    with `400 sandbox_not_configured`.
- `input.options.race` (`test` only, `go` profile only): add `-race` to the `go test` step.
- `input.options.integration` (`test` and `check` only, `java`/`go`/`csharp` profiles; exclusive
  with `coverage` and `list_tests`): run the integration plan — Java Maven `mvn -B
  -Dstyle.color=never verify` (Failsafe, reports read from `target/failsafe-reports` beside
  surefire), Gradle `gradle --no-daemon integrationTest` (`build/test-results/integrationTest`),
  Go `go test -json -count=1 ./...` (uncached), C# `dotnet test --filter Category=Integration`.
  A `test_filter` attaches as `-Dit.test=<filter>` (Maven verify), `--tests <filter>` after the
  `integrationTest` task (Gradle), `--filter` (C#) or `-run` (Go).
- `input.options.build_args` (up to 16 self-contained entries, 256 bytes each; `test`/`check`/
  `build`/`lint` on `java`/`csharp`/`go`): extra allowlisted arguments appended to the matching
  build-tool steps only (`mvn` `-P<profile>`, allowlisted `-D<property>` and goals; `gradle`
  tasks/flags/`-P<key>=<value>`; `dotnet` options such as `--configuration=Release`,
  `--framework=net8.0`; `go` test flags such as `-count=1`, `-tags=integration`, `-run=…`,
  `-bench=…`, inserted before package patterns). Shell metacharacters, URLs, arbitrary flags and
  unknown properties (e.g. `-Dexec.mainClass`) are refused at create and in the runner spec.
- `GET /api/capabilities`: each profile reports its markers, job kinds, tools, test types,
  coverage support and formats, and `list_tests` discovery support; the document also lists
  accepted/refused job kinds and static compiled-in `runner_capabilities` flags (including
  `java`, `csharp`, `coverage`, `list_tests`, `race`, `dependency_upgrade` with
  `dependency_upgrade_profiles: ["rust","python","js","go"]` and `dependency_upgrade_modes:
  ["in_range","latest"]`). Those flags describe this build's runner
  plans, not the worker's `CODING_RUNNER_*` environment gates. Additive fields for task-facing
  clients: `analyze_families[]` (`name`, `description`, `result_key`, `supported_ecosystems`,
  and fixed `thresholds[]`/`caps[]` entries of `{name, value, unit, description}`),
  `scan_checks[]` (`{name, description}` for `secret`, `dependencies`, `iac`), `sources`
  (`kinds`, `upload` limits, `inline.max_bytes`, `git {enabled, host, allowlist_only}` where
  `enabled` reflects whether `CODING_SOURCE_REPOS` is configured), and `presets[]` (`id`,
  `title`, `description`, `kind`, `families`, `profiles`). `contract_modes[]` lists the
  supported contract modes (`name`, `description`, `output_schema` = `coding.contracts/1`), and
  `runner_capabilities.contract` is the static flag for `contract` job support in this build.
  Duplication discovery advertises `coding.duplication/6` in `schemas` (keeping `/2`–`/5`),
  `runner_capabilities.analyze_exhaustive: true` and top-level `duplication_modes:
  ["bounded","exhaustive"]`; `runner_capabilities.analyze_options` and `analyze_blocks` remain
  true for their additive request fields.
  Job-kind entries for `analyze` and
  `scan` additionally carry `title`, `description`, `source_kinds` (`inline`, `upload`,
  `workspace`, `git`) and `requires_source`; other kinds omit these keys.
- `input.analyze`: closed analyze request (`families`, optional `scope`, optional
  `duplication`). `families` is a bounded list of `structure`, `complexity`, `duplication`,
  `dependency`, `quality` and `hunts`; omitted/empty means every family applicable to the tree's
  detected ecosystem. `scope` (`path_prefix`, `include`, `exclude`, `languages`; ≤64 relative
  globs per list, ≤256 bytes each, ≤32 languages) applies to `structure`, `complexity` and
  `duplication`; escaping or malformed globs are rejected. `duplication` (`config: off|repo`,
  `mode` bounded|exhaustive (default bounded), `budget.max_pairs_verified` positive integer
  (exhaustive only), `cursor` `pairs:<next_pair_ordinal>` (exhaustive only; malformed or bounded
  is rejected), `min_tokens` 1..=100000, `min_lines` 1..=10000,
  `min_similarity_bp`/`threshold_bp` 0..=10000,
  `kinds` exact|normalized|near, `report` inline|artifact, `granularity` symbol|block|both,
  `block_min_tokens` 1..=10000 (default 30), `block_min_lines` 1..=1000 (default 3),
  `use_default_excludes` optional bool)
  is accepted only when `families` is empty or includes `duplication`. Default `mode: bounded`
  and unset `budget`/`cursor` are omitted on the wire for mixed-rollout safety. When unset,
  `use_default_excludes` applies for `config: "off"` and is disabled when a `.jscpd.json` is
  read so the repo's own `ignore` list is authoritative. Only `analyze` may set it; unknown,
  repeated, out-of-range or non-`analyze` use is `400 invalid_job_input`.
- `input.intelligence`: closed options for the five code-intelligence batch kinds, only those
  kinds may set it. Shared scope fields `path_prefix`, `include`, `exclude`, `languages` (same
  semantics as the workspace intelligence routes) and per-kind fields: `analyses` (only `graph`;
  `cycles`, `coupling`, `routes`, `dead_code`, `boundaries`), `diagrams` (required non-empty for
  `diagram`; `{kind, formats?}` with kind `class|package|component|sequence|er|use_case` and
  formats `conveyor_uml|mermaid|plantuml|dot`, default `conveyor_uml` + `mermaid`), `anchors`
  (only `traceability`; caller `AnchorInput`s), `paths` and `include_workspace_diff` (only
  `impact`; `include_workspace_diff` defaults true and applies when the source is a workspace).
  These kinds take one `source` (inline, upload, workspace or a github.com git source — git is
  fetched with the App through the `CODING_SOURCE_REPOS` allowlist); `input.sources` is refused.
- `JobInput`: exactly one of `source` (single) or `sources` (1–8 named sources, each with its own
  `profile`); both together or neither is a 422 `invalid_job_input`.
- `Source`: `inline` (paths + content, 48 KiB summed), `git` (url, ref, depth), `upload`
  (`POST /api/sources` first — server fills url/token/sha256; a client-supplied one is refused),
  `workspace` (`{"kind": "workspace", "id": …}`; the worker snapshots the workspace's current
  revision into the upload transport at claim time and reports `workspaces: [{id, revision}]` on
  the result). `parity_schema` and `parity_behaviour` carry typed contracts under `input.parity`;
  `parity_perf` is refused at create (`400 unsupported_job_kind`) — no consumer and no
  deterministic contract.
- `Profile`: `rust` (default, omitted on the wire) | `python` | `js` | `go` | `c` | `java` |
  `csharp`.

## Runner plans

Plans are compiled-in tables (`src/runner/mod.rs`), never a shell string:

- rust: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build`,
  `cargo test`.
- python: `uv lock --check`/`uv sync`, `ruff check`, `ruff format --check`, `ty` (scoped to
  `src`, like the estate's CI), `pytest`.
- js: the package manager is selected from the materialised tree — `bun.lock`/`bun.lockb` →
  bun, `pnpm-lock.yaml` → pnpm, `package-lock.json`/`npm-shrinkwrap.json` → npm, else
  `package.json`'s `packageManager` field, else npm. Each manager has its own compiled-in argv:
  install (`bun install --frozen-lockfile` / `npm ci` / `pnpm install --frozen-lockfile`), then
  `<pm> run lint`, `<pm> test` or `<pm> run build`; `bun test` also writes a JUnit report. Format
  is `<pm> run format`; lock is `<pm> install`.
- go: `gofmt -l .` (any stdout fails the step), `go vet ./...`, `go build ./...`, and
  `go test -json ./...` (`go test -json -count=1 ./...` with `options.integration`); the JSON
  event stream is parsed into `result.tests`. Format is `gofmt -w .`; lock is `go mod tidy`.
- c: a `CMakeLists.txt` tree runs `cmake -S . -B .coding-build -DCMAKE_BUILD_TYPE=Debug`,
  `cmake --build .coding-build` and `ctest --test-dir .coding-build --output-on-failure
  --output-junit <path>`; a Makefile-only tree runs `make` and `make test`. Lint and format run
  `clang-format` over the tree's discovered C/C++ sources (`--dry-run --Werror` for lint, `-i`
  for format). `lock` is `unsupported` for C/C++ (there is no lockfile).
- java: the build tool is selected from the materialised tree — `pom.xml` → Maven,
  `build.gradle`/`build.gradle.kts` → Gradle. Maven runs `mvn -B -Dstyle.color=never test` for
  test, `mvn -B -Dstyle.color=never verify` with `options.integration` (Failsafe) and `mvn -B
  -DskipTests package` for build; Gradle runs `gradle --no-daemon test`,
  `gradle --no-daemon integrationTest` with `options.integration` and `gradle --no-daemon
  assemble`. Lint and the check plan run
  `google-java-format --dry-run --set-exit-if-changed` over the discovered `.java` sources; when
  the formatter is absent from the runner image the step is reported `unavailable` (and a lint
  job with no other check is `unsupported`) rather than failing the tree. Test reports are read
  from `target/surefire-reports/TEST-*.xml` (Maven), `target/failsafe-reports/TEST-*.xml` (Maven
  `verify`), `build/test-results/test/TEST-*.xml` (Gradle) or
  `build/test-results/integrationTest/TEST-*.xml` (Gradle `integrationTest`); when no XML report
  exists and the console carries a `Tests run:` / `tests completed` summary, that honest count is
  parsed instead. Static test discovery also walks `src/integrationTest/java`,
  `src/integration-test/java` and `src/it/java` beside `src/test/java`. Format is
  `google-java-format --replace` over the discovered `.java` sources; `lock` is `unsupported`
  (Maven/Gradle resolve during build).
- csharp: `dotnet format --verify-no-changes` (lint), `dotnet build` (build) and `dotnet test`
  (test; `dotnet test --filter Category=Integration` with `options.integration`), with the test
  step writing a TRX report (`--logger trx;LogFileName=…`) that is parsed
  into `result.tests`; when no TRX file exists, the console summary (`Passed! - Failed: …,
  Passed: …, Skipped: …, Total: …`) is parsed instead. Format is `dotnet format`; `lock` is
  `unsupported`.

A test step that exits 0 but whose structured report shows zero executed tests is recorded as an
`unavailable` check (never a pass); a job with zero checks is `unsupported`. Test history maps a
run with zero executed cases to `not_run` (never `passed` or a pass-rate sample).

With `input.options.coverage`, the test step writes the profile's report and
`src/runner/coverage.rs` parses it: Rust `cargo llvm-cov nextest --lcov` (one step, no doctests),
Python pytest-cov JSON (via `uv run --with pytest-cov`), Go `go test -coverprofile`, JS
`bun test --coverage-reporter=lcov`, C gcov-instrumented build plus `gcovr --xml`, Java JaCoCo XML
(Maven plugin goals, or Gradle `jacocoTestReport` with the runner-owned
`.coding-jacoco.init.gradle` init script enabling `reports.xml.required`) and C# coverlet
Cobertura XML under `.coding-coverage/`. With
`input.options.list_tests`, `src/runner/discovery.rs` parses the lister output
(`cargo nextest list --message-format oneline`, `pytest --collect-only -q`,
`go test -list . ./...`, `ctest -N`, `dotnet test --list-tests`).

Single-source jobs materialise at `/tmp/src`; multi-source jobs at `/tmp/sources/<name>` with a
per-source `.target`. One Pod serves every source, so a Rust target and its pinned Python sources
share one throwaway PostgreSQL/Redis and one result.

A source that does not carry any marker its profile needs (`Cargo.toml` / `pyproject.toml` /
`package.json` or `tsconfig.json` / `go.mod` / `CMakeLists.txt` or `Makefile` / `pom.xml`,
`build.gradle` or `build.gradle.kts` / a root `.sln` or `.csproj`) is `unsupported`
(exit 2) for the whole job before any step runs — never a misleading failing check. A service
that will not start or dies mid-step is exit 3, not a verdict about the code.

`parity_openapi` has no command plan: after the trees materialise, `src/parity.rs` reads each
source's root `openapi.json` and compares them in-process, bounded by document size, `$ref` depth
and a capped report. It runs inside the Pod on purpose — the documents are untrusted input, and
the Pod is where untrusted input is parsed. Its marker is the document itself, not a build file.

## Report kinds (`crate_map`, `dependency_upgrade`, `sbom`, `sbom_vulns`, `image_scan`)

Like the security kinds, none of these executes a command plan. The four tree kinds run after
the sources materialise and **before** the profile-marker gate: the ecosystem is detected from
the tree, not from `input.profile`, so a Python repository sent as `rust` is still answered.
`image_scan` accepts `input.image` or a Dockerfile tree in `input.source`.

- `crate_map` maps a `uv.lock` tree's direct `PyPI` dependencies through the compiled-in table
  (`data/pypi_to_crates.toml`), reporting unknown names `unmapped`; a tree without a resolved
  lock is `unsupported`.
- `dependency_upgrade` asks for the newest release of each direct dependency: `uv tree
  --outdated` for a `uv.lock` tree, `cargo metadata` plus the crates.io sparse index for a
  `Cargo.lock` tree, `npm outdated --json` / `pnpm outdated --json` or the `bun outdated` table
  for a JavaScript/TypeScript tree (kept to direct `package.json` dependencies, manager
  `package-lock.json`/`pnpm-lock.yaml`/`bun.lock` selected by lockfile or `packageManager`; npm and
  pnpm install the locked tree first, without scripts, because they compare what is installed), and
  `go list -m -u -json all` for a `go.mod` tree. The check is green only when the lookup
  completed; an unreachable index, a failed tool or unparseable output is `failed`, never an
  empty "everything is current". C/C++, Java and C# answer `unsupported` with a reason (no
  allowlisted outdated/update task; no C package manager). `input.upgrade.ecosystem` (`rust`,
  `python`, `javascript` or `go`) selects the ecosystem in a tree that declares several: only that
  one is looked up or upgraded, and the job is `unsupported` when its files are not at the project
  root. Without it the runner detects one ecosystem from the root. With
  `input.upgrade.apply: true` it runs the ecosystem's in-range update
  (`cargo update [-p]`, `uv lock --upgrade[-package]`,
  `<pm> update [-- pkg]`, `go get -u …` + `go mod tidy`; a named package must be a direct
  dependency and its locked version must move, else the job is `failed`) and returns the changed files gzip+base64
  in `result.files` (gated on `CODING_RUNNER_MUTATE`). With `input.upgrade {apply: true, mode:
  "latest"}` (aliases `all`/`major`) it bumps every outdated direct dependency to its newest
  stable release: Rust rewrites `Cargo.toml` constraints and runs `cargo update`; Python
  rewrites `pyproject.toml`/`requirements*.txt` constraints to `>=<latest>` and runs `uv lock
  --upgrade[-package]` (toolchain pins `requires-python`/`.python-version` are never touched; a
  selected requirement pinned with `--hash` fails the job before any rewrite);
  JavaScript/TypeScript rewrites `package.json` constraints to `^<latest>` and runs `<pm>
  install`; Go runs `go get <module>@latest` per outdated direct module plus `go mod tidy`.
  Findings list the outdated dependencies beside the changed manifests and lockfiles. The
  runner image toolchains are fixed (Rust as pinned in this repository's `rust-toolchain.toml`,
  uv with CPython 3.12/3.13/3.14, Node 26.15.1 + npm/pnpm/bun, Go 1.23.4 with `GOTOOLCHAIN=local`,
  JDK 21/Maven/Gradle, .NET 8): toolchain bumps are explicit workspace edits, documented in
  `docs/MCP.md`.
- `sbom` runs syft `dir:.` for a `CycloneDX` report; a report that does not parse is `failed`.
- `sbom_vulns` runs syft then grype `sbom:<tmp>` and returns bounded findings; missing tools are
  `unsupported`, an unparseable report or nonzero exit is `failed`, never green.
- `image_scan` runs trivy's vulnerability scanner over `input.image`, or over the `FROM` base
  images parsed from Dockerfiles in `input.source` (bounded: 16 files / 256 KiB each / 8 distinct
  images; stages, `scratch` and resolved `ARG` defaults are handled). Public images only: private
  registries get an explicit `unsupported` (no registry credential is configured).
- All five are gated on the worker's runner image and refused **before a Pod exists** when the
  flag is off: `CODING_RUNNER_CRATE_MAP`, `CODING_RUNNER_DEPENDENCY_UPGRADE`,
  `CODING_RUNNER_SBOM` (shared by `sbom` and `sbom_vulns`), `CODING_RUNNER_IMAGE_SCAN`. `format` and `lock` are gated the same way on
  `CODING_RUNNER_MUTATE`: small results carry `files: [{path, sha256, size,
  encoding:"gzip+base64", data}]` inline; results over 64 files or 96 KiB compressed+encoded are
  uploaded to the job artifact transport and returned as `files_artifact: {count, total_bytes, sha256}`.
  The ecosystem is detected from the manifest (`Cargo.toml` / `pyproject.toml` / `package.json`
  or `tsconfig.json` / `go.mod` / `CMakeLists.txt` or `Makefile` / `pom.xml` or
  `build.gradle(.kts)` / root `.sln` or `.csproj`), never from a lockfile the job may be creating.
  Python format runs the baked `ruff` tool directly, so a lockless tree formats deterministically
  without `uv run --frozen`; Java runs `google-java-format --replace`, C# runs `dotnet format`.
  C/C++, Java and C# have no lockfile kind in this runner, so `lock` is `unsupported` for them.

## Bounded command kind (`command`)

`kind: command` carries a closed `CommandSpec` (`input.command`, only for this kind):

```json
{"argv": ["cargo", "add", "serde"], "cwd": "service", "mutates": true,
 "services": {"postgres": true, "redis": false}, "timeout": 300}
```

- `argv` is exec'd directly — never through `sh -c` — so `;`, `|`, `$()`, backticks and newlines
  in an argument are literal bytes of that argument (the Java/C#/Go build-tool rules additionally
  refuse shell metacharacters outright). `argv[0]` must be a bare program name from the
  compiled-in allowlist (`cargo`, `rustc`, `rustfmt`, `uv`, `ruff`, `python`/`python3`,
  `pytest`, `node`, `bun`, `npm`, `pnpm`, `go`, `cmake`, `make`, `ctest`, `clang-format`,
  `sqlx`, `java`, `mvn`, `gradle`, `dotnet`); its subcommand and flags are checked by an explicit
  per-program rule (`mvn` allowlisted flags, `-P<profile>`, allowlisted `-D<property>` and goals
  `test`/`verify`/`package`/`compile`/`test-compile`/`integration-test`/`clean`; `gradle`
  allowlisted flags, `-P<key>=<value>` and tasks `test`/`check`/`build`/`assemble`/`integrationTest`;
  `dotnet` `test`/`build`/`format`/`restore` with bounded options; `java` `-jar <relative.jar>`,
  `-cp <relative path> <MainClass>` or `--version`). Shells, path binaries, `publish`/`login`,
  interpreter `-c`/`-e` eval flags, `--git` dependency flags and any argument carrying a URL or
  remote scheme are refused at create (`400 invalid_job_input`) and again inside the Pod. Caps: 64
  argv elements, 4 KiB per argument, 16 KiB total; captured stdout ≤ 32 KiB and stderr ≤ 16 KiB
  (`stdout`/`stderr`/`stdout_truncated`/`stderr_truncated` on the result); the whole output is in
  the job's `runner_log` artifact (the last 4 MiB of the log).
- The command runs on one `input.source`; `cwd` is a relative path inside that source (symlinks
  that leave the tree are refused). `timeout` bounds the command (`1..=86400` seconds), capped by
  the job deadline; a timeout reports `status: timeout`, SIGTERM reports `cancelled`.
- When the source is a single Rust tree (`Cargo.toml` at its root) or the argv's program is
  `cargo`, the job restores the dependency cache before the command, saves the built registry
  dependencies afterwards and reports `cache {hits, misses, errors}` as a `test` job does. Any
  other command runs untouched — no archive fetch, no save and no `cache` field — because a
  command's argv is arbitrary.
- `services.postgres` / `services.redis` start the existing lazy throwaway PostgreSQL 19 /
  Redis immediately before the command and export `TEST_DATABASE_URL` + `DATABASE_URL` (Postgres)
  and `TEST_REDIS_URL`, `REDIS_URL`, `REDIS_HOST`, `REDIS_PORT` (Redis) to that child only. No
  extra credentials are placed in the Pod manifest; it keeps the same Restricted-PSS isolation
  as every other kind. `sqlx` is refused `--database-url` so it uses the exported throwaway DSN.
- `mutates: true` snapshots the source tree before/after and returns changed files in the
  existing gzip+base64 `result.files`/artifact transport, and removed files as
  `result.deleted_files` (at most 1,000; the changed files then always use the artifact).
  Changes under `dist`, `build`, `bin`, `obj`, `target` and the other skipped directories, and
  changed links, are not returned: `result.ignored_changes` counts them and names the places.
  `format`, `lock` and `dependency_upgrade` report them too, but still fail on a deletion.
  `mutates: false` returns no files.
- `POST /api/workspaces/apply` with `{id, expected_revision, job}` applies such a change set in one
  transaction. The job must have succeeded on exactly that workspace revision, and the stored
  files must match the count, size and sha256 on its result line; otherwise nothing is written.
  At most 2,000 files, 64 MiB uncompressed and 1,000 deletions (`413 workspace_too_large`).
- Gated before a Pod on `CODING_RUNNER_COMMAND` (`worker` env); off means create/claim refuses
  with `sandbox_not_configured` and no Pod exists.

## Security kinds (`scan`, `analyze`)

Both run in the Pod after the trees materialise, and both are answered by whether the tool
actually ran and its JSON report parsed — never by the tool's own notion of "found something".

- `scan` is tree-based and ignores `input.profile`: **secrets** with betterleaks (always; the
  repository's `.betterleaks.toml` when present, else the image's vendored fleet config, with the
  config's sha256 on the check), **dependencies** by detected manifest (`Cargo.lock` →
  cargo-audit; `pyproject.toml`/`uv.lock` → `uv export` then pip-audit; `requirements*.txt` →
  pip-audit directly; any other known lockfile → `trivy fs`), and **iac** with `trivy config`
  when the tree carries a Dockerfile, compose file, Terraform, Kubernetes manifests or Helm
  (a tree with no IaC marker gets an `iac` check `unavailable`, never a silent pass). An
  ecosystem with no scanner is a check `unavailable` with a reason.
- `analyze` detects its ecosystem from the tree, not from the profile and runs the requested
  families (`input.analyze.families`, default all applicable for that ecosystem). Each family is
  reported in `result.analysis[]` (`{source?, ecosystem, families[]}`) with status
  `ran|failed|unsupported` and a reason when not ran, and mirrored as a check for the shared
  verdict:
  - `structure` — bounded file/symbol/LOC counts and per-language file counts (`structure`).
    Tree-sitter parses Rust, Python, JS/TS/TSX, Go, C/C++, Java and C#.
  - `complexity` — per-function cyclomatic complexity and line span from the same tree-sitter
    parse, bounded top-N (`complexity`).
  - `duplication` — deterministic exact/normalized/near clone clusters over
    function/container units from the tree-sitter outline plus normalized-token shingles for
    symbol-less files, plus (with `granularity: block|both`) AST statement-block units from
    tree-sitter function bodies, class/container bodies and module top level. HTML/Jinja
    templates (`.html`, `.htm`, `.jinja`, `.jinja2`, `.j2`) and CSS stylesheets (`.css`) use a
    local self-contained extractor instead of tree-sitter: HTML units are matched element
    subtrees plus Jinja `macro`/`block` regions, and CSS units are balanced-brace rule blocks;
    Svelte components (`.svelte`) reuse the HTML element extractor for markup and capture
    `<script>`/`<style>` content as units tokenized as JavaScript/TypeScript and CSS, and SQL
    scripts (`.sql`) extract top-level `;`-separated statements with SQL comments, `'...'`
    strings (`''` escapes) and `"..."` identifiers; these are structural regions (not full
    semantic equivalence), with block granularity using element children / Jinja body regions,
    CSS declaration bodies, Svelte script/style bodies and SQL statements. The analysis file cap is
    5,000 files (512 KiB per file, 50,000-file raw walk cap unchanged). Engine
    `coding-duplication` 6.0.0, contract `coding.duplication/6`. Request
    `input.analyze.duplication` is additive over `/5`: **bounded** (default; exact `/5` behavior:
    caps, quotas and defaults unchanged) or **exhaustive** (`mode: "exhaustive"`, removing the
    5,000 unit/block caps, 256 block-seeds/file cap, 1,000 symbols/file cap, 8,000-token shingle
    cutoff, global shingle budget and LSH/winnow/`MAX_NEAR_CANDIDATES` truncation). Exhaustive
    accepts an optional `budget.max_pairs_verified` (positive integer) and an optional opaque
    resumable `cursor` (`pairs:<next_pair_ordinal>`, decimal without leading zeros) from
    `discovery.cursor`; both are rejected in `bounded` mode and a malformed cursor is rejected.
    A verification budget returns a deterministic resumable partial: `discovery.complete=false`,
    `discovery.budget_exhausted=true` and `discovery.cursor` for the next pair ordinal;
    resubmitting the same request with `cursor` continues so all shards together equal an
    unbudgeted exhaustive run. Artifact upload accepts `/6` and legacy `/2`–`/5`. Symbol units
    are allocated round-robin across files (fair: no alphabetical starvation) within a
    5,000-unit budget; block units have their own 5,000-unit budget and a separate per-file
    256-seed cap (`block_cap` detail carries `cap`, `retained`, `omitted`, `files`, `seeds`,
    `per_file_seed_cap`, `per_file_seed_cap_files`), and clusters never mix granularities. All
    `/5` caps apply only in `bounded` mode.
    Symbol and block units have separate shingle budgets; a unit records
    `shingles_truncated` and `shingle_cap` reports `shingles_dropped` rather than clearing the
    whole shingle set silently. Block windows only span adjacent AST sibling statements
    (functions, containers, decorated definitions and imports break a run), comments/`pass` do
    not join a run, and shifted windows therefore cannot swallow intervening definitions. Near
    similarity uses the sequence-aware `token_sequence_shingle_jaccard_v2` metric (default
    `min_similarity_bp` 6500; `options.min_similarity_bp_lowered` records when a request lowers
    it); near candidates are ranked before the 256 cap and every near member must be similar to
    every accepted member (pairwise clique, not a seed star). Clusters whose members overlap on
    the same file's line span are rejected before assignment, and block clusters fully contained
    in a retained symbol/file or higher-priority block cluster are pruned. Each cluster carries
    `granularity` (`symbol`/`file`/`block`), `same_file`, `overlap_lines`,
    `min_pairwise_similarity_bp` and `actionable`; each location carries `role`
    (`production`/`test`/`generated`). The report (`duplication`) carries `engine`, `files`,
    `loc`, `clusters` (true count), `clusters_retained`, `clusters_omitted`, `items_returned`,
    `items_omitted`, `duplicated_lines`, `ratio_bp`, `removable_lines`,
    `removable_ratio_bp`, `exact_normalized_duplicated_lines`, `exact_normalized_ratio_bp`,
    `files_with_duplicates`, `mode` (`bounded`/`exhaustive`), `discovery` (the census
    guarantee: `complete`, `budget_exhausted`, `cursor` (`null` when idle) and stage objects
    `enumeration {complete, units_total, units_eligible, units_represented,
    units_unrepresentable}`, `representation {complete, units_with_complete_shingles,
    shingles_total}`, `candidates {complete, candidate_pairs}`, `verification {complete,
    pairs_verified, pairs_remaining}`, `clustering {complete, clusters_derived}`), `delivery`
    (`clusters_retained`, `clusters_omitted`, `items_returned`, `items_omitted`, `complete`),
    `units` (`cap`, `collected`, `files_parsed`, `files_unit_skipped`, `loc_parsed`,
    `loc_unit_skipped`, `seeds_total`, `seeds_unattempted`), `sampling` (`exhaustive`,
    `seeds_total`, `seeds_attempted`, `seeds_unattempted`; `exhaustive` is true only when
    `mode == exhaustive` and `discovery.complete`, never inferred from seeds alone; in
    exhaustive mode `seeds_total` is the full enumerated universe and `seeds_attempted ==
    seeds_total` when complete), `by_kind[]` (per-kind clusters/locations/files/
    duplicated_lines/removable_lines/ratio), `by_kind_detail[]` (kind × granularity × role),
    `truncated`, `complete` (inline report completeness; `discovery.complete` is the census
    guarantee and delivery retention stays separate), closed `truncation_reasons` plus typed
    `truncation_details[]` (one per reason, each carrying `scope: "discovery" |
    "delivery"`; distinct `cap`, `retained`, `omitted`, `files`, `seeds`,
    `per_file_seed_cap`, `per_file_seed_cap_files`, `shingles_dropped` fields — no overloaded
    `affected`), `coverage` (file-coverage completeness only; `complete` is NOT cluster-list
    completeness), `scope`, `exclusions`, `config` (`.jscpd.json` path/sha256, per-key
    `applied`/`superseded`/`ignored`, and `unimplemented` recognized keys such as `gitignore`),
    `options` (including `near_metric`, `min_similarity_bp_lowered` and per-field `sources`),
    optional `gate` and optional `artifact` manifest. Each cluster carries `cluster_id` (stable
    fingerprint over kind, language, granularity and full member locations, independent of
    line moves), `similarity_metric` (`content_identity`, `token_sequence_identity` or the near
    metric id), `locations_total`, `locations_omitted` and `locations[]`; `tokens` is the
    largest member token count and `lines` the largest member line span. Inline `items` are
    ranked cross-file production exact/normalized first, then actionable near by similarity
    desc, then test/same-file/non-actionable; bounded at 30 clusters / 10 locations per cluster.
    The artifact carries every retained cluster and location (the inline location cap is
    recorded per item as `locations_omitted` and does not make the artifact incomplete).
    `duplicated_lines` (`duplicated-lines-union/v1`) is the deduplicated union of inclusive
    member line spans across retained clusters, merged per path; `ratio_bp` is half-up
    `duplicated_lines / units.loc_parsed` (falling back to `loc` when `loc_parsed` is 0), and
    `removable_lines` counts members after the first canonical member per cluster. `coverage`
    partitions every walked file: `files_walked = files_eligible + files_outside_scope` and
    `files_eligible = files_analyzed + sum(files_skipped.*)` where `files_skipped` splits
    `excluded_scope` (config `path` scope), `excluded_config` (repo `ignore`),
    `excluded_default`, `unsupported_language`, `too_large`, `unreadable` and `cap`;
    `unsupported_extensions[]` lists `{extension, files}` against `unsupported_language`, and
    every matching exclusion rule is counted (not first-match). `coverage.complete` means all
    eligible files were read (it is not cluster-list completeness). `gate` (present when a
    threshold is configured) carries `metric`, explicit `basis`, requested `kinds`,
    `threshold_bp`, `threshold_origin` (`request`/`repo_config`), primary `value_bp`/`passed`,
    `exact_normalized_value_bp`/`exact_normalized_passed`, `comparable_to_jscpd: false`,
    `enforced: false`, `verdict` (`pass`/`fail`/`indeterminate`), `indeterminate_reason`
    (`clustering_truncated` — retained wire value meaning discovery incomplete — or
    `no_primary_metric`) and `metrics[]`
    (`exact-normalized-duplicated-lines/v1` primary over the requested exact/normalized kinds
    plus advisory `near-duplicated-lines/v1` when near was requested). Metrics and gate are
    computed from the complete discovered pair/cluster set before delivery retention; `verdict`
    is `indeterminate` only while `discovery.complete == false` (discovery-scoped truncation:
    `walk_cap`, `file_cap`, `file_too_large`, `unreadable`, `symbols_cap`, `unit_cap`,
    `block_cap`, `shingle_cap`, `near_candidate_cap`, `budget_exhausted`). Delivery retention
    (`cluster_cap`, `location_cap`, `item_cap`, `result_line_budget`, `artifact_cap`) never
    makes the verdict indeterminate. A gate verdict never
    marks the `analysis:duplication` check `failed` while `enforced: false`: the check passes
    and its reason records the advisory verdict; the check carries the cluster count as
    findings. Default exclusions (generated/snapshot/locale/minified/declaration) apply unless
    disabled or a repo config is present; repo `.jscpd.json` `path`/`ignore` entries are
    normalized (`./app`, `app/`, `.`), `path` is intersected with the request scope and `ignore`
    is additive. In `report: "artifact"` mode the self-contained payload
    (`coding.duplication/6`; `/2`–`/5` still accepted on upload for legacy runners) carries the
    full report metadata, `mode`, `discovery`, `delivery` (with the discovery-stage counts),
    every retained cluster/location/flag, `by_kind_detail`, `sampling`,
    typed truncation details and `units.per_file` seed accounting, and does not copy inline
    `items_returned`/`items_omitted`; the manifest records engine + contract. `complete` keeps
    its `/5` meaning for the artifact payload (no engine/coverage cap cut the retained list);
    `discovery.complete` is the census guarantee. It is gzip+json
    uploaded and fetched as the exact uploaded bytes (no JSON re-serialisation), so
    `sha256(response) == artifact.sha256`. An artifact over the transport cap degrades the
    result (`artifact_cap` truncation reason, report truncated/incomplete) rather than failing
    the family; any other upload failure marks the family and its check failed. If the result
    line exceeds its 192 KiB budget, inline items are halved, locations trimmed (updating
    `locations_omitted`), then items dropped (`result_line_budget`) while counts, gate,
    coverage and the artifact manifest survive. Job-level `result.provenance` records
    `engines[]` (`family`, `name`, `version`, `contract`, `family_version`, e.g.
    `coding-duplication 6.0.0`), `resolved_commit` and `commit_provenance`: git sources record
    the checkout commit with `commit_provenance: "job_result"`; uploaded sources keep
    `resolved_commit: null` with `commit_provenance: "client_head"`.
  - `dependency` — bounded recursive lockfile/manifest inventory (`dependencies`, `items[]` with
    `{name, version?, kind, path}`) covering uv/poetry/Pipenv/conda, npm/yarn/pnpm/bun, Cargo,
    Go, Maven/Gradle, NuGet, composer and Bundler, with per-manifest paths.
  - `quality` — clippy (Rust), ruff `--isolated` diagnostics (Python), eslint (JavaScript/
    TypeScript), `go vet ./...` (Go), `google-java-format --dry-run --set-exit-if-changed`
    (Java) and `dotnet format --verify-no-changes` (C#). A binary the runner image does not carry
    is `unsupported` with a reason naming the missing tool.
  - `hunts` — clippy security lints (Rust), ruff `--select S` (Python), semgrep with the pinned
    community ruleset for the other semgrep languages (JavaScript/TypeScript, Go, Java, Ruby, PHP,
    C#, C/C++). A missing ruleset is `unsupported`, naming the ecosystem.
  A family an ecosystem cannot run (C/C++ quality/dependency; Ruby/PHP structure/complexity/
  duplication; HTML/CSS structure/complexity; shell) is never in the default set and answers
  `unsupported` with a reason when requested. HTML and CSS trees support only the `duplication`
  family (element/Jinja-region and rule-block units); a shell-only tree with no default family is
  `unsupported`, naming what was detected.
- Findings live on the check and the family report (`findings {count, truncated, items}`); each
  item carries the rule (`id`), message (`title`), file/target path (`path`, relative to the tree
  root) and `line` when the tool reports one. Finding, report and inventory lists are bounded, and
  the result line stays inside its budget. A scan/analyze that ran and found advisories is
  `succeeded` — green means "the analyzer ran", and the summary carries the finding count.
- A scanner that could not start, or whose report did not parse, is a `failed` check. A job where
  no scanner could run is `unsupported`. The terminal job status maps the result one-to-one:
  `unsupported` and `timed_out` are terminal non-passes (see the migration `0004`).

### BDD step lists (`.coding-bdd.json`)

The `tests` family judges Gherkin scenarios by what their steps check. In a tree that holds no source
code, or only HTML, CSS or shell, it does so when the job names the family. It reads the step
definitions of `playwright-bdd`, `cucumber-js`, `pytest-bdd`, `behave` and Rust `cucumber`. An
executor with a fixed step list has none, so the repository describes its steps in
`.coding-bdd.json` in the tree root:

```json
{
  "act": ["I open {string}", "I click {string}"],
  "check": ["I expect to see {string}"],
  "checkAbsence": ["I expect not to see {string}"],
  "checkStatus": ["the response status is {int}"]
}
```

| Key | Meaning |
|---|---|
| `act` | steps that do something and check nothing |
| `check` | steps that fail when something expected is missing |
| `checkAbsence` | steps that only say something is not there |
| `checkStatus` | steps that check a response status, which rules out an error page |

- Every key is optional and holds a list of strings; `$comment` and `$schema` are ignored. A
  pattern is the whole step without its keyword. `{string}` stands for a quoted text, `{int}` and
  `{float}` for a number, `{word}` for text without spaces and any other `{name}` for any text. A
  pattern that starts with `^` is a regular expression.
- Bounds: 64 KiB, 1,000 patterns, 512 bytes per pattern. The file is parsed, never executed. An
  unknown key, a bad value or a file over a bound makes the step checks `not_computed` with the
  reason.
- When the tree also has step definitions, both apply: a step has a check when either says so.
- Without step definitions and without this file, `scenario_without_check`, `step_without_check`,
  `absence_only` and `unbound_step` are `not_computed`; only a scenario without a `Then` step is
  still reported. A scenario with a step nothing is known about is counted in the check's reason
  and not judged.
- `unbound_step` is a `warning` for a step without a definition in a feature file of which another
  step has one. When no step of a feature file has a definition, that is one `low` finding for the
  file, and its steps are not judged.
- `unbound_step` is not computed when the tree defines steps for a runner that is not read, such as
  Cucumber in Java, Kotlin, Go, C# or Ruby. It is undecided when a step pattern cannot be read, or
  when a Python `given`, `when` or `then` comes from a module that is neither `pytest_bdd` nor
  `behave` and is not resolved.
- Source files that a limit leaves out, and files in `build`, `dist`, `vendor` and similar
  directories, are searched for `@verify` ids and step definitions as well. Only `node_modules` and
  minified files are not. A minified file, or a generated file that is too large, is left out. When
  it defines steps, `unbound_step` is undecided and names it.
- A file that defines steps can still be unread: it is outside the scope, too large or cannot be
  read. The steps of the feature files that use the same language, or no known definition, are then
  not judged, and the checks name the file. When only a possible helper is unread, a step that may
  check through it is undecided.
- An undecided step is not reported. The checks are then `unverified`, with the number of such steps
  and the place of the first.
- `validation.code` on a `.feature` file searches the whole workspace once for files that define
  steps, then reads those and what they import, up to 200 files and 4 MiB. When the search takes
  more than 4 seconds or the search slots are in use, or when more files define steps than are read,
  the result is `not_computed`. An `analyze` job with the `tests` family has no such limit.
- In a step definition, a wait that names a condition counts as a check, because it fails without
  it: `waitForURL`, `waitForSelector`, `locator.waitFor()`, Selenium `until`, `getBy...` and
  `findBy...`. A timeout, a wait for a load state and a click do not count. In Rust, `unwrap`,
  `expect` and `?` count on a lookup or such a wait, and not on an action. On anything
  else, such as the plain field `world.result.as_ref()`, a `Then` step is undecided. In a helper a
  plain field makes the step undecided only when nothing uses its value.
- `expect` is also recognised under another name: a renamed import, `expect.configure(..)`,
  `expect.extend(..)`, and any call that is followed by a matcher such as `.toBe(..)`.
- A `pytest-bdd` function with `@scenario(...)` is not judged as a test but through its feature
  file. When that file was not read, the checks say so and name the function.
- Keywords are read in English and Dutch. A feature file in another language is not judged, and the
  checks say so, `empty_test` and `skipped_tests` too.
- `unverified_scenario` is not reported for a scenario whose every step is known: its executor
  runs it, so the scenario is its own test. `@verify` ids of tests are read in Rust, Python,
  JavaScript and TypeScript files. When the tree has tests or step definitions in another language
  the rule is not computed. A tag on a whole file
  counts as proof but is not named in the findings of its single tests.
- Tags on an `Examples` block are not read, so `@skip` there is not seen. An outline is reported
  as without a check only when that holds for every row.

### Runner tools

The runner image pins every scanner: betterleaks 1.10.1, cargo-audit 0.22.2, ruff 0.17.6,
pip-audit 2.10.1, **trivy 0.76.2** (image OS CVEs, `trivy config` IaC, `trivy fs` fallback),
**syft 1.57.0** (CycloneDX SBOM) and **semgrep 1.188.0** with the community ruleset pinned at
commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Every download is pinned by release-asset
sha256; the trivy vulnerability DB is fetched per job into `/tmp`, never baked, so a stale image
cannot serve a stale DB silently.

The language profiles pin their toolchains too: Rust at the version in this
repository's `rust-toolchain.toml` (`RUSTUP_TOOLCHAIN`; a target repository's own
`rust-toolchain.toml` is ignored), uv 0.13.7 with CPython 3.12, 3.13 and 3.14
(`UV_PYTHON_DOWNLOADS=never`; any other Python version fails with uv's own message), Node.js
26.15.1 (with npm), pnpm 9.15.3, Bun 1.1.38 (no yarn), Go 1.23.4 (go + gofmt,
`GOTOOLCHAIN=local`; a `go`/`toolchain` directive above 1.23.4 fails with Go's message),
Eclipse Temurin JDK 21.0.5_11, Maven 3.9.9, Gradle 8.10.2, google-java-format 1.22.0
(sha256-pinned all-deps jar) and .NET SDK 8.0.404 come from version-pinned official images or
release assets; CMake/CTest and clang-format come from the Debian trixie apt packages of the
`postgres:19` runtime base. Coverage and discovery tools are
installed in the build/image too: the `llvm-tools-preview` component plus `cargo-llvm-cov` 0.6.19
(from the pinned Rust toolchain), `gcovr` 8.2 and `pytest-cov` 7.0.0 (in the baked pytest tool
environment) via uv tool installs. The runner image build smoke-checks `node`, `npm`, `pnpm`,
`bun`, `go`, `gofmt`, `java`, `mvn`, `gradle`, `google-java-format`, `dotnet`, `cmake`, `ctest`,
`clang-format`, `cargo llvm-cov`, the `llvm-tools-preview` component, `gcovr` and `pytest_cov`.

### Deliberately not ported from `coding-security`

The retired Python service had a wider surface. These parts are deliberately absent, not
forgotten:

| `coding-security` capability | decision | reason |
|---|---|---|
| snippet validate / sandbox-config | not ported | this service runs repository trees under one compiled-in plan and never executes caller-supplied snippets or container config. |
| patterns catalogue | not ported | rules are the pinned tool rulesets (semgrep community rules, betterleaks); a database-backed catalogue would make a verdict depend on mutable state. |
| async scan/poll/report model | not ported | a job already is the async unit — POST, `POST /api/jobs/status`, events; a nested scan lifecycle would duplicate it. |
| system-dependency file generation | ported as deterministic text | `/api/packages/system/{known,detect,dockerfile,ci,script}` generate Dockerfile, CI and shell install text from the bounded known mapping and workspace evidence; nothing is executed, the runner toolchain stays fixed at image build time, and script generation supports `apt-get`, `apk`, `dnf`, `yum`, `brew`, `pacman` and `zypper` with honest `unavailable`/`no_known_matches`/`degraded` states. |
| HTML/shell SAST | not ported | the pinned ruleset has no dependable rules for them; `analyze` answers `unsupported` for hunts on those trees instead of a misleading pass (HTML duplication is supported). |
| grype dependency scanning | adopted | `sbom_vulns` runs syft + grype; trivy remains for OS image CVEs, IaC and fallback lockfiles. |

## Sandbox

`src/sandbox.rs` builds the Pod: read-only root, one 8 GiB `emptyDir` at `/tmp`, the pinned
`CODING_RUNNER_IMAGE`, and `CODING_JOB_SPEC` in the environment. When the compilation cache is
configured, the tenant is not cache-disabled and the worker minted a per-job storage session via
STS `AssumeRole` (an inline policy scoped to exactly the job's read/write prefixes with no list,
delete or copy grant, lifetime beyond the job deadline), the Pod also has a native `cache-proxy`
sidecar (`initContainers` with `restartPolicy: Always`, its own 256 MiB temp `emptyDir` with at
most two concurrent PUT buffers against a 128 MiB per-object ceiling, the session credential on
the sidecar only and worker-fixed read/write prefixes, liveness on `/healthz`) and the runner
gets only non-secret anonymous cache client settings pointing at loopback `127.0.0.1:4227`; the
runner container carries no storage credential and the Pod carries no parent identity or Secret
reference. When STS is unavailable, rejects the request or is not configured, the Pod is created
without the cache sidecar or any cache environment and the job runs uncached. A GitHub git source is fetched service-side and reaches the Pod as an upload whose
worker-set `origin` keeps the repository/branch cache scope (caller-supplied origin is stripped). A tenant on `CODING_SCCACHE_DISABLED_TENANTS`
gets a Pod with only `CODING_JOB_SPEC` (and the optional `CODING_RUNNER_CARGO_JOBS` count), no
cache environment, sidecar, Secret reference, cache volume or dependency-cache offer; its runner
job carries `no_cache: true` and never runs sccache. Log reads name the `runner` container
(`?container=runner`). Resources follow the
tier on the job row: a heavy job requests 1 CPU / 2 GiB and is limited to 4 CPU / 19 GiB on the large
kata profile (its VM must *boot* with the memory — above ~6 GiB it is never hot-plugged); a light job
requests 500m / 1 GiB and is limited to 1 CPU / 2 GiB on the small one. When the cache sidecar is
present the runner container's limits are reduced by the sidecar's share (100m CPU / 64Mi memory)
and its requests by 10m CPU / 16Mi memory, so Pod limit totals stay unchanged and CPU request
totals stay at the tier; the sidecar requests 10m CPU / 32Mi memory to meet the namespace
LimitRange minimum, leaving the Pod memory request total 16Mi above the base tier (2064Mi heavy,
1040Mi light). Profile and multi-source capability are refused
**before a Pod exists** when the pinned runner image predates them (`CODING_RUNNER_PROFILES`,
`CODING_RUNNER_MULTI_SOURCE`), and so is every kind an image may or may not implement:
`scan`, `analyze`, `crate_map`, `dependency_upgrade`, `sbom`, `sbom_vulns`, `image_scan`, the bounded
`command` kind and the mutating `format`/`lock` kinds each need their own `CODING_RUNNER_*`
flag, off by default. AST block duplication (`granularity: block|both` or block thresholds) is gated by
`CODING_RUNNER_ANALYZE_BLOCKS`. The new language profiles are also gated by their own capability flags —
`CODING_RUNNER_JS`, `CODING_RUNNER_GO`, `CODING_RUNNER_C`, `CODING_RUNNER_JAVA` and
`CODING_RUNNER_CSHARP` — and the profile must also appear in `CODING_RUNNER_PROFILES`; with a
flag off a job naming that profile is refused before a Pod exists. `CODING_RUNNER_MUTATE` gates
`format`/`lock` for every profile, including `js`, `go` and `c`. `CODING_RUNNER_CONTRACT`
gates the `contract` kind the same way: when off, a `contract` job is refused before any Pod
exists with `sandbox_not_configured` (non-retryable).

A Pod waiting on an image or config reason, or one the scheduler calls `Unschedulable`, is
`Stuck`: retryable infrastructure reported before the job timeout, never a verdict about the
code. The worker's clock starts at Pod creation and adds the `Pending` interval back (capped at
120 s), because the runner's own clock starts when its container does.

## Store and tenancy

PostgreSQL (`sqlx`, runtime queries only, migrations embedded from `migrations/` via
`sqlx::migrate!`). The tenant is the trusted `X-Tenant-Id` header (`src/tenant.rs`), with
`CODING_DEFAULT_TENANT` as the fallback used by the client when none is configured. Every store
query is tenant-scoped, including the HTTP MCP state tables from migration
`0013_mcp_http_state.sql` (`mcp_aliases`, `mcp_current_workspaces`, `mcp_workspace_revisions`,
`mcp_deleted_workspaces`, `mcp_jobs`, `mcp_idempotency`, `mcp_tasks`), whose primary keys
include `tenant_id` so replicas share state without session affinity and cross-tenant tasks are
indistinguishable from unknown ones.

### Migrations (0001–0024; 0019 and 0021 unused)

| migration | contents |
|---|---|
| `0001_init.sql` | placeholder (no schema) |
| `0002_core.sql` | jobs, job events, initial workspaces table |
| `0003_sources.sql` | uploaded source archives |
| `0004_job_statuses.sql` | terminal `unsupported`/`timed_out` statuses |
| `0005_workspaces.sql` | durable workspace trees, blobs, files, base snapshot |
| `0006_workspace_idempotency.sql` | workspace route idempotency claims |
| `0007_workspace_bases.sql` | per-repository delivery bases and imported entries |
| `0008_job_idempotency.sql` | job request hash and active-key uniqueness |
| `0009_workspace_history.sql` | immutable revision manifests (`workspace_revisions`, `workspace_revision_files`) |
| `0010_workspace_symlinks.sql` | symlink file mode `120000` |
| `0011_job_files.sql` | changed-file job artifact transport |
| `0012_workspace_roots.sql` | workspace roots, origin and `read_only` |
| `0013_mcp_http_state.sql` | HTTP MCP identifiers-only state tables |
| `0014_job_artifacts.sql` | complete report artifact transport |
| `0015_projects.sql` | projects and project repositories |
| `0016_security.sql` | async security scan tasks and stored results |
| `0017_testing.sql` | test suites/runs/steps, test runs and cases, quality scores |
| `0018_sessions.sql` | interactive workspace sessions |
| `0020_github.sql` | workspace git state/branches/commits and stored GitHub webhook events |
| `0022_annotations.sql` | append-only annotations |
| `0023_jobs_context.sql` | `jobs.context jsonb NOT NULL DEFAULT '{}'` display metadata (project, repo, action, workspace) |
| `0024_test_runs_not_run.sql` | widens `test_runs.status` to include `not_run` (a run that executed zero tests) |

`0019` and `0021` have no migration file (numbering gaps).

## HTTP surface

Every handler is registered once, through `routes!` in `src/lib.rs`, so the served router and
the OpenAPI document cannot drift; the two spec paths are mounted directly beside the router so
the document does not document itself. The mounted route modules are `src/routes/`:
`actions`, `annotations`, `artifacts`, `capabilities`, `contracts`, `git`, `github`, `health`,
`jobs`, `mcp`, `packages`, `projects`, `security`, `sessions`, `sources`, `testing`,
`validation`, `webhooks`, `workspaces`. Route families (the workspace, project, git, security,
testing, session, package, annotation and evidence routes are static-path `POST`s with the id in
the JSON body):

- **health / meta**: `GET /health`, `/api/health` (`{status, version, build}` — `build` is the
  12-char commit sha from `build.rs`, `unknown` when unavailable), `/api/health/ready`, `/api/capabilities`
  (static profile/tool/kind/schema document), `/api/openapi.json`, `/docs/openapi.json` (same
  document, unauthenticated).
- **actions**: `GET /api/actions` (static action catalog), `POST /api/actions/build`
  (server-side typed request builder).
- **jobs**: `POST /api/jobs` (accepts optional display-only `context`), `/api/jobs/status`,
  `/api/jobs/list` (keyset cursor; optional `kind`, `status`, `project_id`, `action_id`),
  `/api/jobs/cancel`, `/api/jobs/events`, `/api/jobs/files`, `/api/jobs/files/upload`,
  `/api/jobs/artifacts`, `/api/jobs/artifacts/upload`; `GET /api/jobs/{id}`,
  `/api/jobs/{id}/events`; `POST /api/jobs/{id}/cancel`.
- **sources**: `POST /api/sources`, `GET /api/sources/{id}/blob`.
- **listener for job Pods** (`CODING_SANDBOX_BIND_ADDR`, `src/sandbox_listener.rs`): only
  `GET /api/sources/{id}/blob` and `POST /api/jobs/{files,artifacts,dev-env-build}/upload`. Each
  takes the job and tenant from its per-job token; tenant headers have no effect there.
- **github**: `POST /api/github` (typed gateway, 94 closed operations).
- **workspaces**: `POST /api/workspaces` (create), `/api/workspaces/status`, `/tree`, `/read`,
  `/blob` (`read`/`blob` accept optional `revision` for historical file bytes), `/archive`
  (streaming gzip tar of the tree at the current or a chosen `revision`), `/search`,
  `/apply`, `/import`, `/diff`, `/symbols`, `/list`, `/delete`, `/restore`, `/revisions`,
  `/checkpoint`, `/graph`, `/architecture`, `/diagrams`, `/traceability`, `/impact`.
- **projects**: `POST /api/projects` (create), `/api/projects/list`, `/get`, `/delete`,
  `/add_repo`, `/remove_repo`, `/graph`, `/stats`, `/architecture`.
- **git / PR validation**: `POST /api/git/status`, `/api/git/diff`, `/api/git/commit`,
  `/api/git/restore`, `/api/git/branch`, `/api/git/push`, `/api/git/fetch`, `/api/git/merge`,
  `/api/git/rebase`, `/api/git/continue`, `/api/git/abort`;
  `POST /api/validation/pr` (deterministic diff, symbol-outline AST diff and public API breaking
  changes, logic-safety checks, context security/performance/maintainability analyzers,
  test-coverage correlation and documentation-sync checks; no model call, `semantic_review`
  always `not_performed`).
- **validation / analysis**: `POST /api/validation/syntax`, `/snippet`, `/snippets`,
  `/references`, `/consistency`, `/architecture-rules`, `/stats`, `/file-reference`,
  `/function-reference`, `/class-reference`, `/function-consistency`, `/class-consistency`,
  `/module-consistency`, `/code`; `POST /api/analysis/api-surface`,
  `/api/analysis/data-models`, `/entrypoints`, `/service-graph`, `/call-graph`, `/docs`.
  The claim-verification routes are deterministic over the workspace tree: file/function/class
  references are tri-state (`valid: true|false|null`) with explicit abstention reasons for
  parse errors, unresolved bases, macros, headers and dynamic assignments; consistency reports
  structural parameter presence plus documentation completeness and always carries
  `semantic: not_computed`; `/code` reports `syntax`, `imports`, `lint` and `tests` (tests that cannot fail; for a `.feature` file its scenarios) each tri-state;
  Python snippets classify imports (`repo`/`stdlib`/`installed`/`declared_not_installed`/
  `unresolved`/`unverifiable`/`not_checked`) and imported-symbol bindings statically when a
  workspace tree is supplied, and never execute code (execution is Pod-only). A scope-aware
  Python reference resolver reports `unresolved_reference` issues with bounded nearest-name
  suggestions (`warning` in snippet mode, `error` in file mode; other languages report
  `not_computed` with `no reference resolver for <language>`). `mode: "file"` compares the
  snippet with the current file read-only: added/removed/changed symbols by parsed
  parameter/return tokens (not the 200-byte truncated signature), and `breaking_call_site`
  issues from graph `Calls` edges matched through imports (dynamic access is `unverified`);
  running tests of the proposed edit is not part of validation and goes through a
  `JobKind::Evaluate` job (`evaluate.changes`, `evaluate.kind: "test"`).
- **security / dependencies**: `POST /api/security/patterns`, `/validate`, `/sandbox-config`,
  `/scan`, `/scan/quick`, `/scan/async`, `/scan/results`, `/scan/stored`, `/report`;
  `POST /api/dependencies/inventory`, `/outdated`, `/vulnerable`, `/report`.
- **testing / quality**: `POST /api/testing/discover`, `/api/testing/tests/run`,
  `/coverage/run`, `/tests/list`, `/tests/batch`, `/suites/*` (create/update/get/list/delete,
  `steps/*`, `execute`, `runs/get`, `runs/advance`, `history`, `metrics`), `/history/*`
  (`record`, `ingest`, `list`, `get`), `/metrics`, `/trends`, `/select`, `/impact`, `/flaky`,
  `/recommendations`, `/parse/failures`, `/parse/junit`, `/parse/coverage`;
  `POST /api/quality/check`, `/history`, `/trends`.
- **sessions**: `POST /api/sessions/open`, `/status`, `/close`, `/exec`, `/services/start`,
  `/services/list`, `/services/stop`, `/services/probe`, `/sync`, `/reap`. `open` answers
  `201` immediately with the row in `opening` state; a detached task waits for the Pod
  (up to 480 s, covering a cold runner-image pull), materialises the pinned workspace tree and
  marks the row `open` (or `failed` + teardown), refreshing a 5 s `updated_at` heartbeat while
  it runs. Clients poll `/status` until `open` or `failed`; the worker sweeps expired sessions
  and `opening` rows whose heartbeat is stale (>120 s) on its reaper tick.
- **packages**: `POST /api/packages/status`, `/install`, `/upgrade/in-range`, `/upgrade/major`,
  `/upgrade/cve`, `/add`, `/remove`, `/replace`, `/system/known`, `/system/detect`,
  `/system/dockerfile`, `/system/ci`, `/system/script` (deterministic shell install script for
  `apt-get`, `apk`, `dnf`, `yum`, `brew`, `pacman` or `zypper` from explicit safe package names
  or workspace detection; nothing is executed).
- **annotations / evidence**: `POST /api/evidence/insights`, `/api/evidence/bug_hunt`,
  `/test_failure`, `/architecture_classification`, `/similarity`; `POST /api/annotations/create`,
  `/list`, `/get`, `/delete`, `/supersede` (proposal `source_refs` grounded against the pinned
  workspace tree when one is available; job targets abstain honestly).
- **webhooks**: `POST /api/webhooks/github` (GitHub App delivery intake, HMAC-verified and
  idempotent by delivery id), `POST /api/webhooks/list` (tenant-scoped stored deliveries).
- **contracts**: `POST /api/contracts/scan` (body `{source?, sources?, mode, paths?, profile?,
  idempotency_key?, timeout_seconds?}`; `mode` is `check|dead_surface|flow|graphql`; exactly one
  of `source`/`sources`; timeout default 900, 1..=86400; paths ≤ 100 relative paths of ≤512
  bytes; builds the same closed `contract` job and delegates to the shared job submission path,
  returning **202** `Job`), and `POST /api/contracts/capabilities` (empty `{}` body; returns
  supported modes with descriptions/output schema `coding.contracts/1` and the scan route's
  input expectations).
- **MCP**: `POST /mcp` (raw JSON-RPC; 404 unless `CODING_MCP_HTTP` is enabled).

### Action catalog

`GET /api/actions` serves the static, compiled-in action catalog (`src/action_catalog/`,
contract version `1`): 325 actions grouped as `execution` (30), `analysis` (36), `security`
(14), `github` (117), `workspace` (27), `contracts` (6), `testing` (31), `quality` (3),
`sessions` (10), `packages` (13), `annotations` (10), `projects` (9) and
`dev_env` (19). Field kinds include
`edits` (typed `EditOp` objects) and `test_cases` (record-case objects) beside the scalar, list,
`source` and `named_sources` kinds. `POST /api/webhooks/github` is a GitHub-to-server signed
callback and is deliberately not catalogued (`webhooks.list` is).
An entry carries its stable dotted `id` (for example `job.test`, `workspace.apply`,
`contract.graphql`, `github.gateway.issues_create`), description, execution target
(`job|github|workspace|session`), typed binding, `requires_repo`/`requires_source`/`destructive`
flags, target endpoint (`method`, `path`) and typed field descriptors (kind, required, enum
values, defaults, limits). Group modules own their entries and typed request builders.
`POST /api/actions/build` takes `{action_id, fields}`, validates the fields against the entry
(unknown, missing, mistyped or out-of-range values are `400 invalid_action_fields`; unknown id
`400 invalid_action`; malformed body `400 invalid_request`) and returns the typed HTTP request
`{method, path, body}` the console submits. A unit test asserts every action's builder produces
its declared endpoint and that every endpoint is a registered OpenAPI route.

The same catalog generates the MCP tool surface: one `coding_action_<id>` tool per action
(dots in the id become underscores, so `job.test` is `coding_action_job_test`) with the catalog
field schema, plus four bounded resource templates. Both MCP transports expose them; see
`docs/MCP.md`. The catalog itself is static and needs no tenant or database read.

## Code intelligence

Six read-only POST routes over a pinned workspace snapshot (`src/intelligence/`) expose
deterministic code facts to agents without bash:

- `POST /api/workspaces/graph` — `coding.graph/1`: nodes (file, module, symbol, test, route,
  scenario, data_entity, dependency) and edges (contains, imports, calls, extends, implements,
  verifies, route_handler, uses) with source anchors, confidence and a digest; optional
  `analyses` (`cycles`, `coupling`, `routes`, `dead_code`, `boundaries`, the last reading
  `.coding/architecture.json` glob rules).
- `POST /api/workspaces/architecture` — `coding.architecture/1`: components, HTTP interfaces,
  SQL data entities/columns, external package dependencies, env integrations and entrypoints.
- `POST /api/workspaces/diagrams` — `coding.diagram/1`: class, package, component, sequence, er
  and use-case diagrams rendered as conveyor-uml JSON (`conveyor-uml-2.5.1-v1` profile elements,
  relationships and a `uml_diagram` view; deterministic UUIDs; code anchors in `meta`), Mermaid,
  PlantUML and Graphviz DOT.
- `POST /api/workspaces/traceability` — `coding.traceability/1`: parses `.feature` files with
  `@verify=<id>` tags, maps scenarios to tests via graph `verifies` edges, resolves caller
  anchor selectors (paths, symbols, routes, tests, verify ids) to code anchors with
  `matched|missing|ambiguous` status, lists unmapped components/routes and computes conformance
  gaps (scenario/test mismatches, code routes vs `openapi.json`).
- `POST /api/workspaces/impact` — `coding.impact/1`: affected files, symbols (reverse call
  closure), components, routes, tests and scenarios for changed paths and/or the workspace diff.
- `POST /api/workspaces/redundancy` — `coding.redundancy/1`: deterministic structural-redundancy
  candidate pairs (`kind: structural|component|scenario`) with stable ids, `shared_features`,
  `similarity_bp` (containment in basis points), shared feature ids in `evidence`, a `reason`,
  echoed `scope`, `symbols_considered`, `truncated`, fixed `limits` and a `digest`. Structural
  symbol signatures come from graph data only (callee target ids, imported file ids, route ids,
  data entity ids matched against the symbol's source span/name, and linked test/scenario ids),
  ignoring the symbol's own name and tokens; pairs are compared within the same ecosystem
  (JS/TS grouped) and emitted at >= 3 shared features and containment >= 60%. Pairwise
  comparisons share one 125,000 budget split into fixed per-phase shares — 62,500 structural
  (50%), 31,250 component (25%) and 31,250 scenario (25%) — echoed as
  `limits.max_structural_pair_comparisons`, `limits.max_component_pair_comparisons` and
  `limits.max_scenario_pair_comparisons`, so a dense structural phase cannot starve component or
  scenario candidates; a phase that exhausts its share sets `truncated` and unused share is not
  carried between phases. Structural pair scans and candidate selection are round-robin across
  ecosystems (deterministic path/line order within each), and `symbols_by_language` /
  `candidates_by_language` report per-language available/considered/`truncated` counts
  (including a language whose pair scan stopped at the structural share). Component candidates
  compare architecture dependency/route sets (>= 2 shared, >= 60% containment); scenario
  candidates compare normalized Gherkin step bigram shingles (>= 2 shared, >= 60% containment)
  and are empty when no `.feature` scenarios exist. **A candidate is structural evidence, not
  proof of semantic equivalence** — it complements token-based duplication, and a human or agent
  must adjudicate every pair before treating it as duplicate, dead or mergeable code.

All six are pure over the workspace `Tree`: deterministic ordering, bounded caps with
`truncated`, no network, no LLM and no execution. `coding-mcp` exposes them as `workspace_graph`,
`workspace_architecture`, `workspace_diagrams`, `workspace_traceability`,
`workspace_impact` and `workspace_redundancy`; the catalog action `analysis.redundancy` also
generates the `coding_action_analysis_redundancy` MCP tool.

The same documents are available as worker-side batch job kinds (no Pod, no process execution):
`graph`, `diagram`, `architecture`, `traceability`, `impact` and `redundancy`. The worker
materialises the job's single source (inline, uploaded archive, workspace snapshot or github.com
git tree via the App), calls the same `src/intelligence/` pipeline functions the routes call,
and returns the route's JSON document — same schema id, caps and deterministic digest — with
`status: "succeeded"` and `workspaces: [{id, revision}]` added for a workspace source. Options
ride in `input.intelligence` (scope filters plus `analyses` / `diagrams` / `anchors` / `paths` /
`include_workspace_diff`); `job_submit` accepts the six kinds, and the workspace MCP tools above
remain the direct route-backed alternative.

## Workspaces

A workspace is a durable, revisioned, tenant-scoped working tree stored in Postgres — the
editable state an agent needs without a container or a shell. It is created empty, from an
uploaded archive (`POST /api/sources`), or from an allowlisted GitHub repository (a tarball
fetched with the App installation token, bounded and validated through `source_archive`). Files
are content-addressed blobs (`workspace_blobs`) plus per-file metadata (`workspace_files`); the
creation tree is kept as `workspace_base_files` for `/diff`. Every size and entry cap comes from
one shared table in `src/limits.rs`: 256 MiB compressed archive, 1 GiB uncompressed, 100 000
entries, 32 MiB per file and 1 GiB workspace total. Every mutation also writes an immutable
revision manifest (`workspace_revisions` + `workspace_revision_files`, migration
`0009_workspace_history.sql`) in the same transaction: revision 0 is always the creation/base
snapshot (`cause: base`), the initial workspace revision records the same tree (`cause: create`),
and apply/import/restore record the resulting revision with cause `apply`/`import`/`restore`.
No-op restores write no manifest and do not move the revision. Blob garbage collection retains
blobs referenced by revision manifests as well as by the current tree and base snapshot.

A write first asks Postgres which of its content hashes are missing and sends only those contents
(`workspace_store::store_blobs_tx`, in batches of at most 512 files or about 8 MiB for a whole tree).
The transaction holds the shared blob lock from before the question until it commits, so the garbage
collection cannot delete a content that was found. A tree whose contents are mostly new still has to
send them once.

### Async create and import

Git-sourced `POST /api/workspaces` and `POST /api/workspaces/import` are accept-then-ingest
(migration `0042_workspace_async_ingest.sql`): the handler validates static input, resolves the ref
to an immutable commit, inserts a workspace row in state `creating` plus one `workspace_ingests`
row (`kind` `create` or `import`, `source` jsonb, `state` `queued`) in one transaction, spawns the
in-process ingest task and returns immediately (201/200 with `state: "creating"` and `skipped: []`;
upload/empty creates stay synchronous and `ready`). The ingest claims the row with a 60-minute
lease (renewed per batch and before opening the tarball stream), streams the pinned commit into
`workspace_ingest_files` + `workspace_ingest_blobs` in bounded batches (one short transaction per
batch under the shared blob lock, storing only missing blobs), records the stream's skipped
entries, and finalizes in one transaction that first asserts the ingest is still `running` and the
workspace is still `creating`. Create copies the staged tree into `workspace_files` and
`workspace_base_files` with revision 0/1; import applies the staged rows with the existing
filter/replace semantics and bumps the revision. Failure marks the ingest `failed` (only when it
was still `running`), marks a create workspace `failed`, restores an import workspace to `ready`
with its old tree intact, and clears staging. A sweeper spawned in the serve path runs every 30 s:
it re-drives queued or lease-expired ingests, fails ingests past 5 attempts, and fails creating
workspaces with no active ingest row. `workspace_status` exposes `state`, error fields and
`ingest` progress (`kind`, `state`, `files_done`, `bytes_done`, `skipped`, the last always an
array, `[]` when nothing was skipped). While `state != "ready"`
every operation except status, list and delete refuses `409 workspace_not_ready` (retryable,
`retry_after_seconds: 5`), enforced in the store primitives: `SnapshotStream::open` (every snapshot
reader), `apply_batch`, the job route's workspace-source validation, and the dev-container and
session open paths. Blob GC retains blobs referenced by `workspace_ingest_blobs` of an active
ingest.

- `POST /api/workspaces/read` and `POST /api/workspaces/blob` accept an optional `revision` to
  read the files as recorded in the immutable revision manifest (`workspace_store::list_revision_files`);
  omitted reads the current tree, an unknown revision is `404 revision_not_found`, a negative
  revision is `400 workspace_invalid`. The `workspace.read`/`workspace.blob` catalog descriptors
  expose the optional `revision` field, and the MCP `read_file`/`workspace_blob` tools accept it.
  A workspace file whose content-addressed blob is missing from `workspace_blobs` answers
  `409 workspace_blob_missing` (deterministic, non-retryable), never a transient `503`.
- `POST /api/workspaces/archive` downloads a workspace's whole working tree, or one recorded
  revision (`{id, revision?}`), as a streaming, reproducible `application/gzip` tar with
  `x-workspace-revision` and `x-workspace-files` headers. It pins the revision through
  `workspace_transfer::PinnedRevision`, checks the shared entry/per-file/workspace caps before
  streaming (`413 workspace_too_large`) and a missing blob (`409 workspace_blob_missing`), and then
  packs through `source_archive::PackStream` on a blocking thread: blobs are loaded in bounded
  batches (256 files / 8 MiB), queued through depth-2 message and depth-4 chunk channels, and
  written to an `http_body::Body` over a bounded `tokio::sync::mpsc` channel, so memory is bounded
  by the batch and channel sizes rather than the tree (~580 MB / 30k files downloads in one
  request). Entries are sorted by path with normalised headers, so the bytes equal
  `source_archive::pack` over the same tree; `POST /api/workspaces/tree` stays the checksum
  manifest (path, bytes, sha256) and the route is tenant-scoped and ready-checked like the other
  workspace routes. It is an HTTP-only binary route (not an action-catalog entry).
- `POST /api/workspaces/apply` takes 1–200 operations (`write`, `edit`, `patch`, `delete`,
  `move`, `mkdir`; `move`/`delete` operate on a directory prefix when the path is not a file) in
  one transaction under the workspace row lock. `expected_revision` turns a lost
  update into `409 revision_conflict`. `edit` requires a unique anchor unless `replace_all`;
  `patch` is a strict unified diff with no fuzz. Caps: 100 000 entries, 1 GiB total, 32 MiB per
  file.
- `search` is literal or Rust-regex (linear time), filtered by path prefix and globs, with
  default excludes (`target/**`, `node_modules/**`, …) and bounded results/bytes. Import applies
  caller globs only, so a committed `dist/` imports. Snapshots read metadata and tree inside one
  locked transaction; mutations and blob GC share an advisory lock; a live idempotency claim is
  refreshed while its request runs; the reaper counts workspace references in single-source,
  multi-source and evaluate job inputs; a no-op apply/restore never bumps the revision; unified
  patches end hunks by line count, not header-looking text. `read` returns UTF-8 text
  (`encoding: "utf-8"`, optional line range, ≤ 512 KiB per file, batch ≤ 1 MiB); a binary within
  the inline cap returns `encoding: "base64"` with `data`, `sha256` and `truncated`; a larger
  binary returns the capped base64 prefix with `truncated: true`. A symlink entry reads as its
  target text (`symlink: true`). `POST /api/workspaces/blob` takes `{id, path, offset?, length?}`
  and returns a base64 byte chunk (`offset`, `length`, `encoding: "base64"`, `data`, `truncated`,
  `next_offset?`) for chunked access up to the 32 MiB file cap; without `length` it returns 64 KiB. `diff` compares the current tree
  with the base snapshot in batches and caps the unified text at 1 MiB.
- `tree` lists sorted entries with a keyset cursor (`after`) and each entry's `symlink` flag and
  git-style `mode` (`100644`, `100755`, `120000`). Symlinks are never followed.
- `symbols` parses Rust, Python, JavaScript/TypeScript (JS/TS/TSX), Go, C/C++, Java and C#
  workspace files with tree-sitter and returns definitions (functions, methods, structs, enums,
  traits, impls, classes, interfaces, namespaces, Java/C# fields and properties; name, kind,
  parent, line range, signature) plus imports —
  navigation, not a verdict. Caps are aggregate across files (2 000 symbols, 1 000 per file,
  2 000 imports of at most 500 bytes each, 2 000 files; `truncated` set when any cap binds). A file
  in a language with no parser is listed in `unsupported[{path, language}]` (bounded) rather than
  silently returning an empty outline.
- `POST /api/workspaces/import` merges a second source (an upload or an allowlisted GitHub repo)
  into an existing workspace, optionally under a destination `prefix` and filtered by
  `include`/`exclude` globs. Existing paths are skipped unless `replace` is set; the caps and the
  `expected_revision` check apply to the merged tree, and the revision moves only when a file is
  written. Import is per-entry: an oversize file (`too_large`), an unsupported tar entry
  (`unsupported_type`) or an escaping symlink (`unsafe_symlink`) is skipped and listed in
  `skipped: [{path, reason, size}]` while the valid entries land; only malformed archives fail the
  whole import. In-tree relative symlinks are recorded as link entries (target text, git mode
  `120000`) and an escaping link is skipped and reported. This is how several repositories share
  one workspace.
- Workspace roots (`migration 0012_workspace_roots.sql`): every workspace has a root `""`
  (whole tree) for its creation base, and each `import` adds a root at its destination prefix
  with `origin_kind` (`empty|upload|git`), `origin_repo/ref/commit` and `read_only`. `POST
  /api/workspaces` and `/api/workspaces/import` accept `read_only: true`; `/api/workspaces/status`
  returns `roots: [{root, origin_kind, origin_repo?, origin_ref?, origin_commit?, read_only}]`.
  A read-only root is enforced before any write: `apply` (all ops), `evaluate.changes`,
  `restore` deltas, another `import` into it and a `github_op` delivery whose `output.root`
  resolves to it are refused `409 path_protected`, with no revision bump. A file belongs to its
  **owning root** — the longest matching root prefix — so delivering a writable root (including
  root `""` beside imported `sources/<name>` roots) selects only files owned by writable roots
  and excludes files under protected descendant roots instead of refusing the whole delivery.
  Checkpoint/restore preserve the roots table unchanged.
- `POST /api/workspaces/revisions` lists a workspace's immutable history in ascending revision
  order (`revisions: [{revision, label?, cause, files, bytes, created_at}]`), with a `limit`
  (default 50, max 200) and an `after` revision cursor; `next` is omitted on the last page.
  `POST /api/workspaces/checkpoint` labels a recorded revision (`label`, or the `name` alias;
  default the current revision) without moving the workspace revision; an unknown revision is
  `404 revision_not_found`.
- `POST /api/workspaces/restore` accepts an optional `revision` (default: the creation/base
  snapshot, revision 0) plus the existing `paths` filter and `expected_revision` check. It is
  transactional under the workspace row lock; a changed restore writes a new revision with cause
  `restore` and returns `changed: true`, an identical restore is a no-op (`changed: false`, same
  revision), an unknown revision is `404 revision_not_found` and a stale `expected_revision` is
  `409 revision_conflict`.
- `create`, `apply`, `import`, `delete`, `restore` and `checkpoint` accept an `Idempotency-Key`
  header: a replay with the same key and request returns the stored response without running
  again; the same key with a different request is `409 idempotency_conflict`.
  While the first request runs, a repeat is `409 idempotency_in_flight` with `retryable: true` and
  `Retry-After`: wait and send the same request again to get its answer.
- Repository allowlists are split: `CODING_SOURCE_REPOS` authorises reads (`from: git`, `import`,
  `repo_tree`, `repo_file`); `CODING_OUTPUT_REPOS` authorises `github_op` deliveries. Both accept
  exact `owner/name` entries, `owner/*` organisation patterns, and `*/*` (or `*`) for any
  repository the configured GitHub credential can access (the credential is then the access
  boundary). `CODING_CREATE_ORGS` accepts `*` for any organisation or an exact organisation
  login.

Workspace routes are a static-path `POST` with JSON body on purpose: conveyor's external action
engine cannot template a path and sends no body on a GET.

### Jobs on a workspace

A job whose source is `{"kind": "workspace", "id": …}` resolves the workspace when it is
**submitted**: a job that only reads (every kind except those below) records the current revision
and runs on exactly that one, however long it waits and whatever is edited meanwhile. Revisions are
immutable and are not pruned, so it is still there. The worker pins that revision, packs it as a gzip tar, and fills the fetch URL/token/hash
exactly like a client upload. The pin (`src/workspace_transfer.rs`) is a row lock on the immutable
revision manifest: a workspace delete waits for it, edits and the blob GC do not. Blob contents come
from a size-bounded disk cache on the worker (`src/blob_cache.rs`, per tenant, hash verified on every
read, removed after three days without a use), and only missing ones from Postgres. The archive stays in the worker's memory and the runner's
`GET /api/sources/{id}/blob` is streamed through the API from that worker (`src/source_relay.rs`);
when the worker's own check through the API fails, the archive is stored in `sources` as before.
Archives are lost when that worker restarts. The worker that takes over the job packs the tree again
and, when it is unchanged, serves it under the same id and token, so a Pod that is still waiting
(the runner retries a 503 for about 165 s) continues. Otherwise the runner reports
`source_unavailable`, and the job is requeued once with a new Pod after the old one is gone.
The runner image and its capability flags are unchanged; the job result gains
`workspaces: [{id, revision}]` so a caller can detect a concurrent edit. A workspace source may
carry an optional `revision` pin (`{"kind": "workspace", "id": …, "revision": N}`), on the single
source, on every `input.sources[]` slice of `evaluate`, and on `github_op` workspace delivery. The
worker checks the pin at claim time **before** creating the upload snapshot or Pod and refuses a
moved workspace with `revision_conflict` (`details.current_revision`), so checks, format,
tests, evaluation and delivery validate the exact revision the caller inspected.

What submission settles (`src/submission.rs`), before a job row exists:

- **A stale pin** (`revision`, or `evaluate.expected_revision`) is refused with
  `409 revision_conflict` and `details.current_revision`. A repeated idempotency key still returns
  the job it created earlier.
- **Kinds whose result goes back to the workspace** — `format`, `lock`, `dependency_upgrade` with
  `apply`, a `command` with `mutates`, and `github_op` — do not record a revision, because changes
  computed from an old tree must not be applied to a newer one. Unpinned, they run on the workspace
  as it is when they start. Pinned, they fail with `revision_conflict` as soon as the workspace
  moves: the worker's reaper checks the queue on every tick (`store::fail_moved_pins`), so the
  caller does not wait for a turn that cannot succeed.
- **A missing profile marker** (`Cargo.toml` for `rust`, and so on) is refused with
  `400 profile_marker_missing` for `test`, `lint`, `check`, `build` and `evaluate` on a workspace,
  inline or uploaded source. `details` names the `expected_files`, the `matching_profiles` of the
  tree and up to ten `candidate_roots`. A git source, an upload stored before its marker files were
  recorded (`sources.landmarks`), a root behind a symlink and an `evaluate` without a profile are
  not judged at submission; the runner answers `unsupported` for them as before.

`kind: evaluate` trials proposed edits against a workspace without mutating it. Its input is
`source: {kind: workspace, id}`, plus `evaluate: {changes: [edit ops], expected_revision?,
profile?, kind?}`; `evaluate.kind` selects `check` (default), `test`, `lint` or `build`, and
`options.coverage`/`list_tests`/`race` follow that underlying kind (`test` accepts them). The worker applies `changes` to an in-memory copy (the same op engine as
`/api/workspaces/apply`), packs the overlay, and sends the Pod an ordinary **check** spec for the
profile detected from the edited tree in precedence order: `Cargo.toml` → rust, `pyproject.toml` →
python, `package.json`/`tsconfig.json` → js, `go.mod` → go, `CMakeLists.txt`/`Makefile` → c,
`pom.xml`/`build.gradle`/`build.gradle.kts` → java, a root `.sln`/`.csproj` → csharp, else rust. The result merges `diff` (unified
diff + stats of the trial edits) and `changes` (per-op outcomes) onto the check result; the
workspace revision never changes. A stale `expected_revision` fails with `revision_conflict`.

### Multi-project workspaces and evaluation

A named source may set `root` to run its profile plan in a subdirectory of the materialised
tree (`CODING_RUNNER_ROOTS`). `format`, `lock` and `dependency_upgrade` accept the same `sources`
form, and their changed-file paths are relative to the workspace root. `evaluate` accepts either
one workspace source or several named workspace slices: `evaluate.changes` apply once to the
target slice's workspace snapshot, `evaluate.kind` selects `check` (default), `test`, `lint` or
`build`, and every referenced workspace is reported in `workspaces`. Structured test results are
on `result.tests[]` (`total/passed/failed/skipped/failures/truncated`), parsed from `pytest` and
`nextest` JUnit XML, Bun's JUnit reporter, CTest's `--output-junit` report, and Go's
`go test -json` event stream.

### Workspace git and GitHub history

`git/fetch` records the fetched commit under its real SHA with its real parents
(`workspace_git_commits.upstream_repo`/`upstream_ref`), and asks GitHub's compare API how it
relates to the commits the workspace builds on. The answers are kept as ancestor facts in
`workspace_git_ancestry`, because the workspace does not store the upstream history itself.

- A branch moves only when that is a fast-forward (`relation: created | fast_forward`), and a
  checked-out branch must be clean. When both sides have commits the other lacks
  (`relation: diverged`) the branch and the working tree stay as they are and the response has
  `merge_required: true`: merge `fetched_commit`.
- Merge and rebase take the merge base from the recorded history. If the shared commit is one the
  workspace never had, the fetch stores its tree as well. A merge whose shared commit is not
  stored is refused with `merge_base_unavailable`; a rebase does not replay upstream commits
  (`rebase_upstream_commit`).
- Push accepts a remote head that moved when it is part of the pushed history, and refuses it with
  `non_fast_forward` otherwise. It never forces a ref. Upstream commits the target repository holds
  are used as parents; into another repository they are recreated as snapshots, so the pushed ids
  differ from the workspace ids there.
- What the files contain is recorded apart from the branch pointers: `workspace_git_lineage` says
  for a revision which revision it follows and which commit it took in. `git/branch` `switch`
  writes the branch's files, as git does, because a pointer that moves alone would make the next
  commit or delivery undo that branch. A restore goes back to the older revision's contents, so
  commits merged since then no longer count as taken in.
- `workspace_git_remotes` keeps the last head seen per remote branch. A push or delivery is refused
  when that head is no longer in the remote branch and its commits would come back. The head may be
  a commit the workspace does not store (another session's, or a delivery's), so the earlier head
  that is part of it is recorded with it in `workspace_git_ancestry`.
- Commit, merge, rebase, switch and fetch lock the workspace and the branch, and compare the
  revision and head they read before they write (`revision_conflict`, `branch_moved`).
- Every import is compared with the tree of its commit (`workspace_git_import_checks`), at import
  or at the first push or delivery. A difference blocks publishing and names the paths.
- The base a delivery compares with (`workspace_bases`) advances when the working tree takes in an
  upstream commit of the same ref, not when a ref is only fetched.

Trees are compared by content hash; only files changed on both sides are loaded. A file that both
sides added with the same content but a different mode becomes executable, where git reports a
conflict.

### Delivery from a workspace

`github_op` accepts a workspace source. Every repository imported into a workspace records its
pinned base commit (`workspace_bases`) and the repo-relative paths that import carried
(`workspace_base_entries`). A workspace delivery resolves `output.repo` plus `output.root` (a
workspace subtree mapped to the repository root) to that base and refuses with
`workspace_base_stale` when the target branch has moved to a commit the workspace did not take in,
before any write. The default is
**overlay** (add/modify only); `output.prune: true` adds `sha: null` deletions only for paths
recorded in the base's entries that are absent from the delivered subtree, and requires a base
(`workspace_base_missing` otherwise). `output.include`/`exclude` filter the delivered tree and
prune candidates; `output.mark_ready` marks a draft PR ready (an already-ready PR is a no-op); an
existing open PR for the branch has its title/body updated only when they differ.
`input.outputs` delivers several targets sequentially with a per-output result; there is no
cross-repo atomicity claim. `output` also carries `branch` (explicit branch under `branch_prefix`,
reused across deliveries so one branch/PR serves a lane), `commit_message` and `draft`. Upload and
inline sources keep the original overlay behaviour.

An existing delivery branch is never replaced. The commit's parent is the branch head, its tree
overlays the head's tree, and the ref moves without `force` (`output_branch_moved` when someone
else moved it first). `workspace_deliveries` records which workspace revision a branch last
received, so the next delivery applies only what changed in the workspace since then: a file only
the branch changed keeps the branch's version (`branch_changes_kept`), a file both changed is
refused (`output_branch_conflict`) unless `output.expected_head` names the current head. The same
content again creates no commit. A source without a base (upload, inline) may only change files of
an existing branch while its head is the commit in `delivered_branch_heads`, this tenant's last
delivery there; any other head needs `output.expected_head`. With `output.allow_moved_base` a moved base is accepted when no
file changed both in the workspace and upstream.

Untouched workspaces are reaped by the worker after `CODING_WORKSPACE_RETENTION_SECONDS`
(default 7 days) unless a queued or running job references them; orphaned blobs go with them.
The sweep never deletes a workspace that still holds unfinished work — uncommitted changes,
unpushed commits, an open conflict, a running merge or rebase, an active ingest or a non-ready
state — and logs each kept workspace with its reasons instead.

`kind: repo_create` creates a new GitHub repository (`input.repo_create: {repo, private?,
description?}`) with `auto_init: true` in an organisation listed in `CODING_CREATE_ORGS` —
deliberately separate from `CODING_OUTPUT_REPOS` — and returns `{repo, url, default_branch,
commit}`. It runs in the worker (no Pod); a non-allowlisted organisation is refused at create
(`400 create_org_not_allowed`) and again at claim time.

### GitHub gateway (`POST /api/github`)

The typed gateway runs 94 closed operations in the worker: issues/labels/assignees/milestones,
branches/commits/compare, pull requests/reviews/checks/merge, Actions runs and workflows, plus
`repos_get` (one allowlisted repository's metadata) and `repos_list` (an allowlisted
organisation's repositories, filtered to `CODING_SOURCE_REPOS`; an owner with no source
allowlist entry is refused before any GitHub call). Bounded diff reads let an agent analyze a PR
or commit without bash: `commits_files` (changed files + patches for one commit, with
`truncated`), `pulls_files` (changed files + patches for one pull request, with `truncated`),
`pulls_commits_list` (paged commit list with `next` and bounded messages), and `commits_compare`
(bounded commit list plus file/patch caps). Patches are capped at `MAX_PATCH_BYTES` (4 KiB) per
file and `MAX_TOTAL_PATCH_BYTES` (128 KiB) per response, lists at `MAX_DIFF_FILES` /
`MAX_COMMITS_LIST` (100); a clipped patch carries `patch_truncated` and the response `truncated`.
A commit message in a list is cut at `MAX_COMMIT_SUMMARY_BYTES` (256) and marked
`message_truncated`; `commits_get` returns all of it. `actions_runs_list`, `pulls_checks`,
`commits_checks` and `pulls_list` leave out the objects GitHub nests in every row
(`actions_runs_get` and `pulls_get` return them for one run or pull request). Reads require
`CODING_SOURCE_REPOS`, writes `CODING_OUTPUT_REPOS`, and merge/workflow control
`CODING_GITHUB_ADMIN_REPOS`. The token is minted per repository owner and never handed to a Pod;
unknown ops and fields are refused. `commits_create_file_changes` accepts an optional
`expected_head_sha` (full 40-character hex commit sha): when the branch head no longer matches it
the gateway answers `409 head_moved` with the current head in `details.head_sha` and writes
nothing (no blob, tree, commit or ref); on success the response echoes `expected_head_sha`. The
branch move is always conditional (`force: false`, the new commit's parent is the head read), so a
push landing between the read and the ref update is refused with the same `409 head_moved` and the
other push stays intact. `GET /api/capabilities` advertises
`github_gateway_features: ["commits_create_file_changes.expected_head_sha"]` from the same
constant the op enforces.

### GitHub App identities

Every GitHub call — git clone, `repo_tree`/`repo_file`, workspace git import, `github_op`
delivery, the gateway and `repo_create` — uses the user-scoped token (`CODING_GITHUB_USER_TOKEN_FILE`
or `CODING_GITHUB_USER_TOKEN`) when one is configured, except owners served by the public App:
the repositories available are exactly those the user can access, and no App key is needed.
Without a user token the App identity is selected by the target repository's owner. The primary App (`CODING_GITHUB_APP_*`, installed on
`nonagenticai`) serves every owner not named in `CODING_GITHUB_PUBLIC_APP_OWNERS`; owners listed
there (the `conveyor-coding` sandbox) use the public App (`CODING_GITHUB_PUBLIC_APP_*`,
installation `170529260` of App `5029921`, which carries `administration: write` for repository
creation). Each identity keeps its own installation token cache. The public trio and the owner
list are all-or-nothing: a partial configuration or an owner list without the App refuses startup
rather than silently downgrading to the primary identity.

## Web console (`web/`)

The console at `https://coding.nonagentic.ai` is the browser front door for licence holders. It
is a SvelteKit (Kit 3, Svelte 5, Node 26) app with server-side rendering and no client-side token
storage.

- **Keycloak login** — the console signs in through Keycloak's **portal** realm as the
  confidential client `coding-web` with Authorization Code + PKCE (S256), handled server-side.
  `/login` on an unauthenticated request builds the authorize URL (state, nonce, PKCE verifier),
  seals the transaction in an encrypted `httpOnly` `coding_oidc` cookie (10 min), and 303-redirects
  to Keycloak (`${PUBLIC_KEYCLOAK_URL}/realms/${PUBLIC_KEYCLOAK_REALM}/protocol/openid-connect/auth`).
  `GET /auth/callback` requires the transaction cookie and a constant-time state match, exchanges
  the code and PKCE verifier at the token endpoint with `KEYCLOAK_CLIENT_SECRET`, verifies the ID
  token against Keycloak JWKS (issuer, audience = client id, nonce, sub, exp), sets the session
  cookie, and redirects 303 to a same-origin `next`. Keycloak denial, missing code, bad state or
  exchange failure returns to `/login?error=…`. The browser only performs top-level navigations
  to Keycloak; token and JWKS calls are server-to-server. Licence-token paste login is gone; v1
  session cookies are rejected.
- **Session** — `coding_session` is an AES-256-GCM sealed envelope v2 (`v2.iv.tag.ciphertext`)
  with `node:crypto`, key = HKDF-SHA256(`SESSION_SECRET`, salt `coding-web`, info `session-v1`,
  32 bytes), per-purpose AAD (`coding_session:v2`), random 12-byte IV, byte-capped at ~3800
  bytes. Payload: `{v:2, access_token, refresh_token, exp, refresh_exp?, user:{sub,name?,email?}}`;
  12 h cookie expiry, `httpOnly`, `SameSite=Lax`, `Path=/`, `Secure` when `ORIGIN` is https.
  Tokens never appear in `localStorage`/`sessionStorage`, URLs, logs or page data. An optional
  encrypted `coding_id` cookie holds the ID token only as the Keycloak end-session hint; a
  120 s `coding_logout` marker makes the post-logout `/login` landing show the signed-out state
  once. Near-expiry access tokens (60 s skew) are refreshed server-side, single-flight per
  refresh-token hash; a refresh `invalid_grant` clears the session, while a network/5xx refresh
  failure answers 503 without logging the user out.
- **Logout** — `POST /logout` (same-origin form) and `GET /auth/logout` clear the local cookies
  and end the Keycloak session at the end-session endpoint (with `id_token_hint` when the
  `coding_id` cookie is present, `post_logout_redirect_uri=${ORIGIN}/login`). The POST returns a
  200 interstitial with a meta refresh to Keycloak because CSP `form-action 'self'` blocks a
  redirect chain after a form submit.
- **BFF proxy** — `src/routes/api/[...rest]` exports the same HTTP methods on one shared handler.
  It rejects requests with no valid session cookie (401 JSON with no upstream fetch), refuses
  cross-origin writes (403), rejects paths escaping `${CODING_UPSTREAM}/api/`, forwards only
  `accept` and `idempotency-key`, injects the Keycloak access token as `Authorization: Bearer
  <access-token>` and never forwards browser `Authorization`, `Cookie`, `X-Tenant-Id` or
  `X-Forwarded-*`. Bodies are capped at 258 MiB (256 MiB gzip archive plus slack; 413),
  `content-type` must be `application/json` or `application/gzip` (415), responses are streamed
  back with hop-by-hop and `set-cookie` headers stripped, and no CORS headers are added. Before
  calling upstream it refreshes near-expiry tokens; an upstream 401 triggers one forced refresh
  and retry, and a second 401 clears the session. Upstream 402/403 licence/entitlement denials
  pass through unchanged with the session kept; the UI maps them (`license_required` → "no
  active coding licence", realm/route/host mismatch → "not authorized") to actionable callouts.
  At the edge, JWT mode accepts the portal access token and resolves its `tenant_id` claim plus
  the tenant's active `coding` licence (granted via portal.nonagentic.ai); the console never
  sets the tenant header. The same refresh/retry path backs SSR page loads (`pageUpstream`).
- **Keycloak is for the browser console** — Keycloak login gates only the browser console at
  `https://coding.nonagentic.ai`. `https://api.nonagentic.ai/coding` REST,
  `POST https://api.nonagentic.ai/coding/mcp`, the `coding-mcp` stdio adapter, CLI `CODING_TOKEN`,
  CI `CODING_GATE_TOKEN`, Claude Code/claude-fleet skills and the git hooks use licence-bearer
  tokens; MCP clients are not required to use Keycloak.
- **Pages** — `/login` (Keycloak sign-in), `/` (redirects to `/projects`), `/projects` and
  `/projects/[id]/...` (repository-first project overview, repositories, graph, insights,
  actions and files), `/jobs` (task-first composer plus filters, cursor paging and job list),
  `/jobs/[id]` (status, timings, cancel, event log polled while non-terminal, readable result
  and error), `/access` (API base `https://api.nonagentic.ai/coding`, MCP endpoint
  `https://api.nonagentic.ai/coding/mcp`, `Authorization: Bearer <licence-token>`, curl and MCP
  client configuration; explains that API and MCP clients use licence bearer tokens, not Keycloak
  sign-in). The shell
  shows the signed-in user's name/email and a Sign out form.
- **Task-first jobs composer** — `/jobs` reads `/api/capabilities` and offers task presets:
  **Find duplicate code** (`analyze`, families `["duplication"]`), **Full static analysis**
  (`analyze`, all applicable families), **Security & dependency scan** (`scan`), **Run tests**,
  **Lint**, **Build**, **Check**, and **Other job kind** (raw capability-listed kind, analyze
  family checkboxes, advanced options JSON). Unsupported presets are disabled with the reason.
  Sources: archive upload (`.tar.gz`, gzip magic `1f 8b`/method `08` and compressed size checked
  client-side, then `POST /api/sources`), browser folder packing (deterministic sorted ustar tar
  with zeroed mtime/uid/gid, gzip via `CompressionStream` with a stored-deflate fallback; default
  exclusions `.git`, `node_modules`, `target`, `dist`, `build`, `.venv`, `vendor`, `caches`,
  editable, with entry/expanded/per-file/compressed caps enforced before upload), allowlisted git
  (`owner/repo` + ref, depth 1, `https://github.com/owner/repo`, offered only when capabilities
  report git enabled), inline files (48 KiB cap) and workspace id. Only repositories on the
  server's git allowlist clone through the GitHub App; the allowlists are deployment
  environment variables (`CODING_SOURCE_REPOS` for reads, `CODING_OUTPUT_REPOS` for deliveries,
  `CODING_GITHUB_ADMIN_REPOS` for elevated writes, `CODING_CREATE_ORGS` for `repo_create`); the
  repository lists accept `owner/name`, `owner/*`, `*/*` or `*`, while `CODING_CREATE_ORGS`
  accepts `*` or an exact organisation login. A repository the deployment's allowlist does not
  include is scanned by packing the local folder or uploading an archive. A live
  **What will be scanned** panel shows the task/families, source summary, analyzer languages,
  fixed duplication exclusions, fixed thresholds and caps, scan checks, source limits and
  allowed git host. The live request preview shows the exact `POST /api/jobs` payload; the
  idempotency key rotates when the payload changes and is reused across retries; invalid input
  disables submit and lists every reason; API errors 400/402/403/404/409/413/422/429/5xx map to
  callouts with a next step while preserving the draft.
- **Result rendering** — results dispatch by shape: duplication (`Duplicate clusters` KPI from
  `clusters`, files, LOC, `duplicated-lines-union/v1` duplicated lines — the deduplicated union
  of unit line spans across clusters, not the sum of cluster lines — cluster cards with
  kind/language/similarity/tokens/lines and `path:start_line–end_line` locations plus symbols; a
  truncated report shows a warning and the bounded raw JSON stays available), other analysis families
  (structure, complexity, dependency, findings; status `ran|failed|unsupported`, supported
  languages and reason), checks with findings, and raw JSON. The event timeline polls every
  second while non-terminal and renders readable event summaries with expandable payloads.
- **Configuration** — `SESSION_SECRET` (required, ≥ 32 chars, fail-fast),
  `KEYCLOAK_CLIENT_SECRET` (required), `ORIGIN` (e.g. `https://coding.nonagentic.ai`, used for
  callback/logout URLs and CSRF/form origin), `CODING_UPSTREAM` (default
  `https://api.nonagentic.ai/coding`), `PUBLIC_KEYCLOAK_URL` (default
  `https://auth.nonagentic.ai`), `PUBLIC_KEYCLOAK_REALM` (default `portal`),
  `PUBLIC_KEYCLOAK_CLIENT_ID` (default `coding-web`), `KEYCLOAK_SCOPES` (default
  `openid profile email`), `PORT` (default 3000), `HOST` (`0.0.0.0` in the container),
  `PUBLIC_APP_NAME` (default `Coding`), `PUBLIC_CODING_API_URL` and `PUBLIC_CODING_MCP_URL`
  (defaults to the live endpoints above). The `PUBLIC_KEYCLOAK_*` names are declared private:
  the browser never talks to Keycloak directly.
- **Health and Dockerfile** — `/healthz` is an unauthenticated `200 ok` liveness/readiness probe
  (`/login` redirects to Keycloak, so it cannot be probed). The two-stage `node:26-alpine`
  Dockerfile runs `npm ci`, builds with placeholder secrets (Kit validates env schemas at build
  time), `npm prune --omit=dev`; the runtime copies `build`, `node_modules`, `package.json`, sets
  `BODY_SIZE_LIMIT=36M`, runs as `node`, listens on `PORT=3000`, and healthchecks `/healthz`.
- **Local dev/test** — from `web/`: `npm ci --registry=https://registry.npmjs.org/`, `npm run
  build`, the lint/prettier check and production dependency audit, `npm run test` (Vitest),
  `npm run ci:verify` (svelte-check) and `npm run test:e2e` (Playwright; PR-safe and fully mocked
  — a mock Keycloak on `127.0.0.1:3412`, a Node stub upstream on `127.0.0.1:3411`,
  `npx vite dev --host 127.0.0.1 --port 3410 --strictPort` with
  `CODING_UPSTREAM=http://127.0.0.1:3411`, `SESSION_SECRET` ≥ 32 chars,
  `KEYCLOAK_CLIENT_SECRET`, `ORIGIN=http://127.0.0.1:3410`,
  `PUBLIC_KEYCLOAK_URL=http://127.0.0.1:3412`, `PUBLIC_KEYCLOAK_REALM=portal`,
  `PUBLIC_KEYCLOAK_CLIENT_ID=coding-web`). Port 8000 is never used.

## Module map

| module | role |
|---|---|
| `domain.rs` | the closed contract and its validation |
| `routes/` | route modules mounted from `routes/mod.rs`: `actions`, `annotations`, `artifacts`, `capabilities`, `contracts`, `git`, `github`, `health`, `jobs`, `mcp`, `packages`, `projects`, `security`, `sessions`, `sources`, `testing`, `validation`, `webhooks`, `workspaces` |
| `action_catalog/` | static action catalog: 14 group modules (`analyze`, `annotations`, `contracts`, `gateway`, `git`, `github`, `jobs`, `packages`, `projects`, `quality`, `security`, `sessions`, `testing`, `workspace`) plus `build.rs` field validation and typed request builders; 325 actions incl. `contract.scan`/`contract.capabilities`, `packages.system_script`, `analysis.redundancy` and the 9 `projects.*` routes |
| `store.rs` | tenant-scoped PostgreSQL access; the source reaper |
| `job_tier.rs` | the tier of a job from its kind and input |
| `node_memory.rs` | the free-memory and `/dev/shm` floor for starting a light Pod |
| `worker.rs` | claim → prepare → create → reap → record; concurrency, lease, reapers |
| `sandbox.rs` | the job Pod: manifest, create/reattach, state, logs, delete |
| `runner/` | the in-Pod executor: materialise, plans, throwaway PG/Redis, result |
| `runner/security.rs` | `scan`/`analyze`: tree detection, scanner argv, JSON parsers, bounded findings |
| `runner/analysis.rs` | `analyze` families: structure, complexity, duplication, dependency, quality, hunts; scoped walker and coverage |
| `runner/duplication_config.rs` | bounded `.jscpd.json` subset reader and per-family exclusion rules |
| `runner/test_quality/` | tests that cannot fail, one file per language; `bdd.rs` judges Gherkin scenarios by what their step definitions check |
| `runner/test_quality/bdd_config.rs` | bounded `.coding-bdd.json` reader (see "BDD step lists") |
| `runner/reports.rs` | the `crate_map`, `dependency_upgrade`, `sbom`, `sbom_vulns` and `image_scan` reports |
| `runner/mutate.rs` | the `format`/`lock` mutating kinds and their gzip+base64 changed-file result |
| `runner/command.rs` | the `command` kind: compiled-in allowlist, direct-argv execution, output caps, changed files |
| `runner/coverage.rs` | normalized coverage: profile report paths and pure parsers (pytest JSON, lcov, llvm-cov JSON, Go coverprofile, Istanbul, JaCoCo, Cobertura/gcovr) |
| `runner/discovery.rs` | bounded `list_tests` parsers (pytest collect, nextest/cargo list, go test -list, ctest -N, dotnet test --list-tests) plus static JS/TS and Java discovery |
| `runner/contracts.rs` | in-Pod execution of the `contract` job kind, attaching the `coding.contracts/1` report |
| `runner/postgres.rs`, `runner/redis.rs` | lazy throwaway PostgreSQL 19 / Redis inside the Pod |
| `runner/upgrade.rs`, `runner/crate_map.rs` | outdated dependency lookup and the compiled-in PyPI→crate map |
| `parity.rs` | the in-Pod `OpenAPI` diff for `parity_openapi` (slice and union forms) |
| `parity_schema.rs` | the in-Pod database schema snapshot/diff for `parity_schema` |
| `parity_behaviour.rs` | the in-Pod bounded CLI/HTTP replay for `parity_behaviour` |
| `limits.rs` | shared caps for upload, import, pack/unpack and delivery |
| `workspace.rs` | pure tree engine: edit ops, strict unified patch, search, diff, caps |
| `workspace_store.rs` | tenant-scoped Postgres storage for workspace trees (columns, blobs, revisions, history manifests, checkpoint/restore) |
| `workspace_git.rs` | GitHub repository tarball import for `from: git` (bounded, prefixed-stripped); also re-exports `git/state.rs` (branch/commit/revision metadata in Postgres), `git/fetch.rs` (allowlisted fetch with real upstream ancestry), `git/remote.rs` (explicit allowlisted push) and `git/pr_validation.rs` (deterministic PR validation) |
| `project_store.rs`, `projects.rs` | tenant-scoped project groups of workspaces; pure combined graph, statistics and architecture composition (`coding.project_graph/1`, `coding.project_stats/1`, `coding.project_architecture/1`) |
| `contracts.rs`, `contracts/*` | pure-Rust contract scanning (`check`, `dead_surface`, `flow`, `graphql`) and the `coding.contracts/1` report, run inside the runner Pod |
| `hunt.rs`, `hunt/detectors.rs` | `hunt` job kind: deterministic line-based bug-hunter detectors, normalized findings with fingerprints, and `recheck` against a baseline |
| `closure_audit.rs`, `closure_snapshot.rs` | `closure_audit` job kind: read-only GitHub closure snapshot capture (`coding.closures/1`) and pure closed-work audit rules (`coding.closure_audit/1`) with fingerprints and `recheck` |
| `security/` | in-process regex pattern catalog and validation, workspace redacted scan/grading/hotspots, dependency inventory with explicit degraded outdated/vulnerable responses, advisory sandbox recommendations, async scan store |
| `testing/` | static test discovery, job-backed test/coverage requests, durable suite DAGs, run history/metrics/trends/flaky/selection/impact/recommendations, report parsers, quality scoring and history |
| `sessions/` | opt-in TTL-bounded workspace session Pods: model/validation, Kubernetes REST + WebSocket exec client, runtime lifecycle, services, sync/reap and Postgres store |
| `packages/` | manifest and lockfile inventory/deterministic edits (Cargo, Python, JS/TS), runtime binding to jobs and workspaces, system-dependency detection and Dockerfile/CI/install-script text generation (`apt-get`/`apk`/`dnf`/`yum`/`brew`/`pacman`/`zypper`; safe package-name validation; honest unavailable states) |
| `annotations.rs`, `annotations/*` | deterministic `coding.evidence/1` bundles, append-only annotation store, ArchiMate validation with `source_refs` grounding and evidence collectors; no LLM calls |
| `symbols.rs` | tree-sitter outline (Rust/Python/JS/TS/Go/C/C++/Java/C# definitions and imports) for `/symbols` |
| `intelligence/` | pure code intelligence: graph, analyses, architecture bundle, diagrams, traceability/anchors, impact; `imports.rs` (multi-language internal import resolver with explicit unresolved/dynamic issues); `analysis_ext.rs` (API surface, data models, entrypoints, service graph, call graph, docs); `validation.rs` (syntax, references, consistency); `stats.rs` (graph stats/centrality); `rules.rs` (architecture rules over graph edges with `not_computed` for unresolved imports) |
| `intelligence_jobs.rs` | worker-side `graph`/`diagram`/`architecture`/`traceability`/`impact` batch jobs (no Pod) |
| `allowlist.rs` | `owner/name` and `owner/*` repository allowlist matching and the two env lists |
| `github_gateway.rs` | typed GitHub gateway (`/api/github`, 94 closed operations, read/write/admin allowlists) |
| `routes/webhooks.rs` | GitHub App webhook intake (HMAC-SHA256 over raw bytes, idempotent by delivery id) and tenant-scoped stored-events list in `github_webhook_events` (migration `0020_github.sql`) |
| `routes/workspaces.rs` | the workspace HTTP handlers |
| `deliver.rs` | the worker-side `github_op` delivery (branch + PR, no Pod) |
| `source_archive.rs` | the gzip-tar packer, per-entry reader and hostile-input validator |
| `client/` | `coding check`, the catalog CLI (`actions.rs`: `coding actions list\|show`, `coding action <id>`) and the generated git hooks |
| `mcp/` | shared MCP protocol/tools, catalog-generated tools/resources (`actions.rs`), local stdio adapter (`coding-mcp`), HTTP transport (`http.rs`) and the fail-closed `coding mcp-hook` |
| `github_app.rs` | App JWT → installation token for github.com clones |
| `tenant.rs` | the trusted-header extractor |
| `config.rs` | environment configuration |
| `web/` | SvelteKit 3 web console (`coding.nonagentic.ai`), BFF proxy, tests and Dockerfile |
