# Parity with the retired Python coding fleet

Written 2026-12-14. Answers one question: **what does an application like `conveyor` need from the
ten retired Python `coding-*` services that this Rust service does not offer today, and which of
the Python routes are not worth porting?**

Sources are pinned to `origin/main` at the SHAs below. Every claim about the Python side cites a
route inspected in that tree; every claim about the Rust side cites this repository's `src/`.

| Python repo | pinned SHA (2026-12-14) | routes |
|---|---|---|
| `coding-containers` | `8b5ff006` | ~55 |
| `coding-gateway` | `c0356501` | ~120 |
| `coding-github` | `9f375bf3` | ~60 |
| `coding-security` | `97d355cd` | ~50 |
| `coding-ai` | `c33e5348` | 21 |
| `coding-analysis` | `6f3a4053` | 77 |
| `coding-client` | `83e20c04` | library (0) |
| `coding-realtime` | `5a53f90e` | 22 |
| `coding-repo-jobs` | `1bd2e057` | 6 |
| `coding-testing` | `50796857` | 83 |

## Bottom line

- The Python fleet was a **code-graph product**: long-lived workspace containers, a graph database,
  a grammar/cache subsystem, IDE WebSockets, and n8n/MCP clients. gitops #5340 (2026-11-18) retired
  all nine deployed services after an audit found nothing running depended on them; the owner ruling
  in that PR was to forgo the parity oracle and delete.
- **No application in the estate calls the Python API shapes and no application calls any coding
  route except conveyor.** Grep over `conveyor`, `agent`, `care-bus-agents`, `commonpractice` and
  gitops for the internal coding host / the public coding route finds only conveyor. Conveyor's own
  surface to this service is two external actions — `coding_jobs.create` (`POST /api/jobs`) and
  `coding_jobs.get` (`POST /api/jobs/status`) — exposed as the `coding` toolkit in
  `seed/toolkits/coding.json` (tools `jobs_create`, `jobs_get`). Conveyor also has **no wired
  caller yet**: every seeded process template and agent allows only documents/cards actions; the
  sole runtime invocation is the manual `scripts/prove-estate.sh` sending `kind: "lint"`. The
  rewrite/development capabilities are advertised in the create schema and named in process
  acceptance prose, not executed by a flow.
- Therefore the useful parity target is **job-shaped capability**, not the ~430 old routes. The
  job-contract gaps identified in the 2026-12-14 audit (parity kinds, workspace fields,
  dependency-upgrade apply, `github_op` options) have since been closed; the parity kinds,
  workspace source, dependency-upgrade apply and `github_op` delivery options are implemented and
  recorded in the backlog status below.
- The large Python route families (gateway graph/cache/grammars/metrics, analysis tree-sitter
  engine, testing orchestration, realtime WS, AI insights) have **no consumer and no live
  successor**. Porting them would rebuild a retired product; the recommendation is to drop them,
  except for the narrow capabilities listed in the backlog below.
- Conveyor has no local implementation of scan/analyze/sbom/image_scan/crate_map (its `crates/analysis`
  is a deterministic site/app/content analyser), so the Rust job kinds remain the only route to
  those capabilities. Its GitHub client covers branches/commits/PRs/checks/compare/contents
  (never merges) — only the issues API is a gap.

## Conveyor's contract with `coding`

From `conveyor@origin/main`:

- Actions: `crates/actions/src/integrations/external.rs` — `coding_jobs.create` (`POST /api/jobs`)
  and `coding_jobs.get` (`POST /api/jobs/status`).
- Toolkit: `seed/toolkits/coding.json` — key `coding`, two tools: `jobs_create`
  (`coding_jobs.create`, idempotency required, verified by `jobs_get`) and `jobs_get`.
- Input schema: `CodingJobCreateIn` in `external.rs` mirrors `coding/src/domain.rs`
  (`JobInput`, `Source`, `NamedSource`, `OutputSpec`, `ParitySpec`, `ReadSpec`) field for field.
  `CodingJobKind` lists 15 of the 18 kinds: it has no `sbom`, `sbom_vulns` or `image_scan` variant. Its
  `parity` input carries the `OpenAPI` shape; this service now also types `parity.schema` and
  `parity.behaviour`, while `parity_perf` remains refused at create with no input shape.
- Rewrite process definitions name coding capabilities in acceptance prose only:
  - `seed/processes/types/rewrite_slice.yaml` — `workspace_imported`,
    `workspace_test_run_green` ("the unified workspace run — pytest against the sources and
    nextest against the Rust workspace"), `openapi_diff_slice_routes_present_and_equal`.
  - `seed/processes/types/rewrite_parity_qa.yaml` — `schema_diff_equal`,
    `openapi_diff_equal_to_source_union`, `behaviour_replay_equal` (three comparisons: database
    schema, API against the source union, recorded behaviour).
  These map onto the job kinds `parity_openapi` (`src/parity.rs`), `parity_schema`
  (`src/parity_schema.rs`), `parity_behaviour` (`src/parity_behaviour.rs`) and the multi-source
  `check` kind (pytest + nextest in
  one Pod). The templates themselves invoke only `agent.run`/`cards.move` and permit no coding
  action, so the checks are not wired to a job dispatch.
- Conveyor never writes the returned coding job id to `run.external_ref` (column
  `migrations/0002_domain.sql:178`; no writer) — so a conveyor run cannot be traced back to its
  coding job without a caller-supplied `idempotency_key`.
- `docs/SPEC_V2.md:914-915, 1483, 2003` — implementation runs "through coding jobs"; the coding
  actions are `coding_jobs.create|get`. The retired n8n coding node's catalogue
  (`docs/design/coding-catalogue.js`) recorded **367 operations** across the Python fleet — the
  historical size of the surface that is now 11 routes. The T13 gate ("a development job calls
  coding through the broker") is recorded closed in the programme file while no seeded flow
  dispatches one, and T6 is marked "NOT built".

## Service-by-service map

Status legend: **ported** = a job kind does the work; **partial** = job kind exists but does less;
**stub** = accepted and answers `unsupported`; **absent** = no equivalent; **n/a** = library.

### coding-containers (workspaces, port 8691)

| Family (routes) | Rust status | Verdict |
|---|---|---|
| Workspace lifecycle: list/create/get/status/delete, mkdir/touch/write-file/files/search/move/delete (`/api/workspaces/*`) | **ported** — `/api/workspaces/*` routes (`src/routes/workspaces.rs`) create, read, search, apply, import, diff and delete workspaces; `apply` includes `mkdir` and directory-prefix `move`/`delete`; a job consumes `source: {kind: "workspace", id}` and runs in one ephemeral Pod | **ported** |
| Workspace git: status/diff/commit/restore/branch/fetch/push | **absent** | **drop** — delivery is `github_op`; there is no persistent checkout to diff |
| `install-dependencies`, `dependency-status`, `package-upgrade`, `package-modify` | **partial** — `dependency_upgrade` supports the outdated lookup and `input.upgrade {apply: true, packages?}` (lockfile rewrite within manifest constraints, returning changed files); `check` plans install deps; arbitrary manifest add/remove/replace is absent | **fold** — see backlog status row 3 |
| `exec`, `exec/async`, `exec/jobs/{id}` (arbitrary allowlisted command) | **absent, by design** — the runner runs compiled-in plans only (`src/runner/mod.rs`) | **drop** |
| `execute-agent` (Claude Code / Codex), `agent-capabilities` | **absent** | **drop** — conveyor runs agents itself |
| `repos` (secondary read-only repo) | **ported** — multi-source jobs, 1–8 named sources | **ported** |
| `services` (background workspace services start/probe/stop), container health routes, `validation/multi-line-code-snippet` | **absent** | **drop** — no long-lived container; the runner starts throwaway PG/Redis for `test`/`check` |

### coding-github (port 8692)

| Family | Rust status | Verdict |
|---|---|---|
| Repo read: file/tree/`get-repository`/`get-branch`/`compare*` | **partial** — `repo_tree`, `repo_file` (allowlisted repos, App token); no compare/branch-list/search | **drop** the rest — conveyor's own code paths cover them |
| Delivery: `fork`, `create-upstream-pr`, `apply-changes`, `create-pull-request`, `mark-pull-request-ready`, `update-pull-request-body` | **partial** — `github_op` creates/updates a branch + PR from an overlaid tree (`src/deliver.rs`) with `branch`, `commit_message`, `body`, `draft`, `mark_ready`, `prune`, `root` and include/exclude filters; no fork | **ported** (no fork) |
| `validate-pull-request` (security/performance/quality/comprehensive), `pr-actions/*` callbacks, `webhooks/webhook` receiver | **absent** | **drop** — orchestration of retired analyzers and webhook-driven automation; conveyor has its own trigger path |
| Issues/PRs API: get/list/comment/labels/close/merge/pr-checks/list-pr-files/list-workflow-runs | **absent** | **drop** — conveyor owns its GitHub client for branches/commits/PRs/checks/compare/contents (it never merges); the one genuine gap is the GitHub issues API (no method in conveyor's `integrations/github.rs`) — no consumer today |
| `ci-wait`, `ci-wait/{id}` (durable wait for PR checks) | **absent** | **drop** — conveyor polls checks itself |
| `internal/github/clone-token` | **absent** — the worker mints installation tokens internally and never exposes one | **drop** |
| `create-rust-target-repo` | **absent** | **drop** — conveyor's rewrite flow creates repos through its own GitHub integration |

### coding-security (port 8693)

| Family | Rust status | Verdict |
|---|---|---|
| `scan/{container}` (sync/async/quick/report), `analyze-vulnerabilities`, `sbom/*`, `scan/{container}/image` | **ported** as job kinds `scan`, `analyze`, `sbom`, `sbom_vulns` (syft+grype) and `image_scan` (image or Dockerfile base-image tree) | **ported** |
| `dependencies/*` read (inventory, outdated, vulnerable, report) | **ported** — `scan` dependency check and recursive multi-ecosystem inventory (uv/poetry/Pipenv/conda, npm/yarn/pnpm/bun, Cargo, Go, Maven/Gradle, NuGet, composer, Bundler), `analyze` dependency inventory, cargo-deny, `dependency_upgrade` lookup | **ported** |
| `dependencies/*` write (`upgrade`, `upgrade-major`, `upgrade-cves`, `add`, `remove`, `replace`) | **partial** — `dependency_upgrade` with `input.upgrade.apply: true` rewrites the lockfile within manifest constraints and returns changed files; manifest add/remove/replace and major/CVE-targeted edits are absent | **fold** remaining into `dependency_upgrade` |
| `validate` snippet, `sandbox-config/*`, `patterns`, `system/*` (detect/generate-script/dockerfile/ci-config/list-known) | **absent, documented as not ported** (`docs/ARCHITECTURE.md`) | **drop** — snippet execution and generated OS manifests were deliberately excluded; the runner toolchain is fixed at image build |

### coding-repo-jobs (port 8695)

| Family | Rust status | Verdict |
|---|---|---|
| Durable bulk upgrade queue (`/api/repo-jobs/*`) applying upgrades across owned repos and driving a draft PR | **partial** — `dependency_upgrade` is a per-job lookup or `apply: true` lockfile rewrite; `github_op` delivers a tree as a PR/draft | **fold** into those two kinds; the queue itself is conveyor's flow orchestration |

### coding-testing (port 8689)

| Family | Rust status | Verdict |
|---|---|---|
| Test execution (`/api/tests/*`, `/api/tests/execute/*`, language executors, workspace runs) | **ported** — `test`, `check`, `lint`, `build`, `format` and `lock` kinds with `rust`/`python`/`js`/`go`/`c`/`java`/`csharp` profiles, coverage for every profile (Gradle Java coverage writes the runner-owned `.coding-jacoco.init.gradle` init script to enable the JaCoCo XML report; Python coverage injects `pytest-cov` with `uv run --with pytest-cov`), bounded `list_tests` for rust/python/go/c/csharp/js/java (Makefile-only C answers `unsupported` at run), JS `test_filter`, Java/C#/Go `integration` + `build_args` plans, bundled JS eslint/prettier/tsc fallbacks, and `evaluate` options `coverage`/`list_tests`/`race` under `evaluate.kind: test`; plans and parsers are covered by unit and fake-tool tests, while real toolchains run in the kata runner image, not on the CI host | **ported** (guarded integration) |
| Results store/history/archive, orchestration suites and plans | **absent** | **drop** — conveyor's flow records job ids; `GET /api/jobs/{id}` + events is the durable record |
| AI test insights (`/api/tests/ai/*`, 26 routes) | **absent** | **drop** |
| Parity harness (`/api/parity/*`: openapi, schema, behaviour, perf) | **implemented (perf refused)** — `parity_openapi` (`src/parity.rs`), `parity_schema` (`src/parity_schema.rs`) and `parity_behaviour` (`src/parity_behaviour.rs`); `parity_perf` refused at create (`parity_perf` has no consumer). Pure diff/migration-detection and CLI behaviour tests always run in CI; the Postgres 19/Redis integration tests print an explicit `SKIP` when those binaries are absent | **done** — backlog item 1 |

### coding-gateway (port 8687)

`/api/graphs/*` (graph DB `code_graph`), `/api/cache/*`, `/api/grammars/*`, `/api/visualization/*`,
`/api/health/metrics/*` (centrality, rankings, multi-language parser stats), `/api/validation/*`
(entity-consistency checks), `/api/jobs` (Kubernetes pytest jobs), reverse proxy and WebSocket proxy
to the other services, aggregated `/openapi.json` + `/docs`. **All absent; all drop** — the gateway
aggregated services that no longer exist and owned the code-graph database, which gitops #5340
dropped. The only useful residue is `/docs/openapi.json`, which this service serves for its own
single document (PR #59).

### coding-analysis (port 8688)

Tree-sitter static analysis across 8 languages (`/api/analysis/*` 6 sub-routers, `/api/analysis/graphs/*`,
`/api/analysis/visualization/*`, `/api/bug-hunter/*`, `/api/quality/*` + WS). **Absent except**
`analyze` (bounded `structure`/`complexity`/`dependency`/`quality`/`hunts` families) and the
workspace tree-sitter symbol outline (Rust, Python, JS/TS, Go, C/C++, Java, C#). **Drop** — the code-graph
engine, clone detection, contract scanning, bug hunts and quality history were the retired
product's engine; no estate consumer.

### coding-ai (port 8690)

LLM-backed insights, failure analysis, test recommendations, architecture classification
(`/api/ai/*`, 21 routes; all traffic through `worker_management`). **Absent. Drop** — conveyor and
inference-router own the estate's LLM path.

### coding-realtime (port 8694)

WebSocket gateway (`/api/realtime/analysis`, `/api/broadcast/subscribe`, presence, rate-limit
stats). **Absent. Drop** — no IDE client exists; job progress is read by polling
`GET /api/jobs/{id}/events`.

### coding-client (library)

Python shared library: auth middleware (licence introspection, tenant headers, RBAC), models, DB
helpers, service clients. **n/a** — this service carries its own `src/tenant.rs` trust-the-edge
extractor, `src/github_app.rs`, `src/client/`; there is no Python service left to share it with.

## Known correctness gaps in the current contract

None of the gaps in the 2026-12-14 audit remain open:

1. **`parity_schema` and `parity_behaviour` are implemented; `parity_perf` is refused by design.**
   Both carry typed `input.parity.schema` / `input.parity.behaviour` contracts and run in the Pod
   (see "Parity schema and behaviour" below). `parity_perf` is refused at create
   (`400 unsupported_job_kind`) because no consumer requests a latency/throughput comparison and
   shared-hardware timing is not a deterministic parity verdict.
2. **Workspaces are a first-class source.** `CreateJobRequest` has no top-level `workspace` or
   `workspace_id`; a job names `source: {kind: "workspace", id}` (optionally `revision`), and the
   workspace routes create, read, edit, import, diff and delete workspaces (`src/routes/workspaces.rs`).
3. **`dependency_upgrade` supports apply.** Without `input.upgrade.apply` it answers the outdated
   lookup (`src/runner/upgrade.rs`); with `input.upgrade {apply: true, packages?}` the runner
   rewrites the lockfile within the manifest constraints and returns the changed files
   (`src/runner/exec.rs`, `src/runner/mutate.rs`).
4. **`github_op` options are implemented.** `OutputSpec` carries `repo`, `base`, `branch_prefix`,
   `title`, `body`, `branch`, `commit_message`, `draft`, `mark_ready`, `include`, `exclude`,
   `root` and `prune`, and `src/deliver.rs` honours them (including multiple outputs).
5. **`/api/health/ready` exists** (`src/routes/health.rs`).

## Recommendations from the 2026-12-14 audit

The audit's recommendations for this repository have landed (see the backlog status table
below): parity kinds implemented with `parity_perf` refused, workspace fields replaced by the
workspace source, `dependency_upgrade` apply, and `github_op` options. The only remaining item
is on the conveyor side — wiring `coding_jobs.create/get` into seeded flows and recording the
job id in `run.external_ref`. The surfaces marked **drop** above remains dropped: do not port
the code-graph/gateway/analysis/ai/realtime/testing-orchestration families; if a future consumer
appears, reopen per route family with a named caller.

## Backlog status (2026-12-14)

The report above is the point-in-time audit; this section records what has since landed.

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Make parity kinds honest | **done** | `parity_schema`/`parity_behaviour` implemented (`src/parity_schema.rs`, `src/parity_behaviour.rs`, slice C3); `parity_perf` remains refused at create (`400 unsupported_job_kind`) — no consumer and no deterministic contract; conveyor's `CodingJobKind` drops `parity_perf` (conveyor #2588) |
| 2 | Make the workspace fields honest | **done** | top-level `workspace_id`/`workspace` removed, `source: {kind: "workspace", id}` added, workspace routes + `evaluate` + workspace delivery in PRs #61/#62; symbols #64; import/idempotency/split allowlists #65 |
| 3 | Dependency upgrade apply | **done** | `input.upgrade {apply: true, packages?}` rewrites the lockfile within manifest constraints and returns the changed files (PR #68); manifest edits are applied to the workspace and resolved with `lock` (PR #66) |
| 4 | `github_op` options | **done** | `JobKind::GithubOp` doc corrected; `output.branch`/`commit_message`/`draft` and workspace full-tree sync with `sha: null` deletions (PR #62) |
| 5 | Conveyor side | **in progress** | conveyor #2588 (workspace actions, updated create schema, toolkit tools); #2591 (agent grants + `run.external_ref`, blocked on #2588) |
| 6 | Do not port | unchanged | the drop verdicts stand |

Additional agent-facing gaps closed after the report: JS/TS bundled lint/format/typecheck (eslint/
prettier/tsc in the runner image), bounded Java/C#/Go integration builds and `build_args` (Maven
verify/Failsafe, Gradle tasks, Maven profiles), recursive multi-ecosystem dependency scanning and
cargo-deny, `sbom_vulns` (syft+grype) and Dockerfile base-image scanning, workspace `mkdir` and
directory move/delete, `evaluate` test options and JS `test_filter`.

The mutating `format` and `lock` kinds returning
changed files gzip+base64 (#66), `input.options.test_filter` for targeted runs (#67), and the split
`CODING_SOURCE_REPOS` / `CODING_OUTPUT_REPOS` allowlists with `owner/*` patterns (#65).
The bounded `command` kind (lane `lane/command-kind`) closes the codegen/migration gap without a
shell: a compiled-in toolchain/subcommand allowlist, direct argv exec, argument/output caps,
lazy throwaway Postgres/Redis and gzip+base64 changed files — not arbitrary shell execution.

The GitHub gateway (`POST /api/github`) adds `repos_get` and `repos_list` for repository
discovery over the source allowlist (listing filters to allowed repositories and refuses an
owner with no allowlist entry).

Protected read-only workspace roots landed in `lane/protected-workspace-roots` (migration
`0012_workspace_roots.sql`): `read_only` on create/import, `roots[]` on status, and
`409 path_protected` refusals for apply/evaluate/restore/import and a protected delivery root.
Delivery selects files by owning root (longest matching prefix), so a writable root beside
protected `sources/<name>` roots delivers only its own files and never commits a source file.

The workspace surface also has one shared limits table (`src/limits.rs`), per-entry import that
reports `skipped: [{path, reason, size}]`, safe relative symlink link entries (git mode `120000`)
with escaping links skipped, base64 binary reads and chunked `POST /api/workspaces/blob`.


## Parity schema and behaviour (2026-12-16)

### `parity_schema`

`input.sources` names the target and at least one origin; `input.parity` is
`{"target": "target", "schema": {"mapping": {<source>: {"schema"?, "table_prefix"?}}, "ignore": {<source>:
["name" | "schema.name" | "enum:name" | "sequence:name"]}}}` (`schema` may be omitted). Each side
gets its own fresh throwaway PostgreSQL 19 cluster from `src/runner/postgres.rs`, migrated by a
compiled-in per-profile step — Python `uv run alembic upgrade head` when `alembic.ini` (or
`migrations/env.py`) is present, Rust `sqlx migrate run` when `migrations/` and `sqlx` in
`Cargo.toml` are present, otherwise `schema.sql` through `psql` (the fallback works for any
profile, including Java and C#). The throwaway PostgreSQL 19 binaries default to
`/usr/lib/postgresql/19/bin` and can be overridden with `CODING_PG_BIN_DIR`. Catalogs are introspected into a
deterministic snapshot of tables, columns (type, nullability, default, ordinal), primary/foreign/
unique/check constraints, non-constraint indexes, enums and sequences; per-source mapping
normalizes schema/table-prefix and ignore lists drop named objects. The target is diffed against
the union of origins; target-only objects fail equality. The report (`result.parity_schema`)
carries `computed`, `reason` when it could not run (DB binaries, migration or introspection
unavailable), `equal` (true only when computed and zero differences), `counts`, bounded `objects[]`
with differences and `truncated`. The job is `failed` when not equal or not computed.

### `parity_behaviour`

`input.parity.behaviour` is closed: `cases` (1..=100, ordered), optional `ignore_paths` (JSON
Pointers), `compare_stderr` (default false), and `sides` keyed by every source in `input.sources`.
A side is `{"kind": "cli"|"http", "workdir"?, "start": [argv...], "migrate"?: [argv...],
"health"?: "/health", "env"?: {...}, "headers"?: {...}}`. Every `start`, `migrate` and CLI
case argv is validated against the bounded parity-side allowlist
(`runner::command::validate_side_argv`, never a shell): the `command`-kind allowlist plus
`java` (`-jar <relative.jar>` or `-cp <relative path> <MainClass>` with bounded trailing args),
`mvn` (bounded flags and goals `test`/`compile`/`package`/`verify`/`test-compile`/
`spring-boot:run`/`flyway:migrate`/`liquibase:update`), `gradle` (bounded flags and tasks
`test`/`build`/`run`/`bootRun`/`check`/`flywayMigrate`/`liquibaseUpdate`), `dotnet` (`run`,
`<relative.dll>`, `build`, `test` or `ef database update`, bounded flags and relative project
paths), `uvicorn` and `python -m uvicorn` (`module:attr`, `--host`, `--port`, `--log-level`,
`--app-dir`, `--no-access-log`) and `psql` (`-X`/`--no-psqlrc`, `-q`/`--quiet`, `-v
ON_ERROR_STOP=1`, `-f <relative.sql>`, one `postgres://` DSN). Every path must be relative inside
the side's workdir; shells, absolute paths, arbitrary flags/goals and other binaries are refused.
CLI cases add
`args` to `start` and compare exit/stdout (and stderr when `compare_stderr`) with a 1 MiB capture
cap. HTTP sides start against fresh throwaway PostgreSQL and Redis, poll the health path, and
replay ordered requests (`{method?, path, headers?, body?}`), comparing status, an expected header
subset and JSON body (`ignore_paths` applied). Expectations come from inline `expected_exit` /
`expected_status` / `expected_headers` / `expected_stdout` / `expected_stderr` / `expected_body`
or a relative `recording` JSON file (inline fields override the recording). Origin sides run
first, target last. Every case is reported (`result.parity_behaviour.cases[]`, none dropped),
differences and errors are bounded, and `equal` is true only when computed and every case matched.

### Tests and CI coverage

Pure tests always run without external services: schema snapshot normalization, diff and
truncation, migration detection (`detect_migration_in`: Python `alembic.ini` or
`migrations/env.py`, Rust `migrations/` plus `sqlx` in `Cargo.toml`, otherwise `schema.sql` for
any profile), and the CLI `parity_behaviour` replay in `tests/runner.rs` (`python3` on the host).
The `parity_schema` and HTTP `parity_behaviour` integration tests require throwaway PostgreSQL 19
binaries (`/usr/lib/postgresql/19/bin`, override `CODING_PG_BIN_DIR`) and `redis-server`. The
GitHub-hosted CI `checks` job provides Postgres/Redis as Docker services but not host PG19
binaries, so those integration tests print an explicit `SKIP ...` line (never a silent return)
and the pure tests remain the CI evidence; the separate `parity-integration` CI job installs
PGDG PostgreSQL 19 and redis-server, leaves `TEST_DATABASE_URL`/`REDIS_URL` unset and fails on
any `SKIP` marker or missing test, and the kata runner image carries both binaries and runs the
integration path.

### Why `parity_perf` stays refused

`rewrite_parity_qa` names schema and behaviour comparisons, not latency or throughput; no consumer
asks for a perf comparison, and wall-clock timing on shared hardware is not a deterministic
verdict. `parity_perf` is rejected at create with `400 unsupported_job_kind` and by domain
validation.

## Code intelligence (2026-12-16)

The retired fleet's value beyond jobs was the code-graph product (`coding-analysis`/`coding-gateway`
tree-sitter graphs, UML/architecture views). That capability is re-established inside this service
without the graph DB or containers (`src/intelligence/`, issue #111):

- deterministic multi-language code graph (`coding.graph/1`) across Rust, Python, JS/TS, Go, C/C++,
  Java, C#, Gherkin and SQL facts;
- graph analyses: module cycles, coupling, route inventory, dead-code candidates and glob boundary
  rules (`.coding/architecture.json`);
- programmatic UML/architecture diagrams (`coding.diagram/1`) as conveyor-uml JSON
  (`conveyor-uml-2.5.1-v1` profile: class, package, component, sequence, use_case) and Mermaid /
  PlantUML / DOT text, deterministic and anchored to code;
- an architecture bundle (`coding.architecture/1`), BDD `@verify` scenario↔test traceability with
  caller anchor resolution (`coding.traceability/1`: ArchiMate/BPMN/UML/BDD ids → code anchors,
  `matched|missing|ambiguous`), and change impact (`coding.impact/1`).

The code graph is job/workspace-scoped and stateless (no long-lived container, no graph database);
retired orchestration, AI-insight, realtime and IDE surfaces remain out of scope.

## Method / evidence

- Route inventories read from each repo's `origin/main` at the pinned SHAs (FastAPI decorators in
  `src/routers/**`, `src/main.py`, `src/app_factory.py`).
- Rust status read from `src/domain.rs`, `src/lib.rs`, `src/routes/*`, `src/runner/*`,
  `src/worker.rs`, `src/deliver.rs`, `src/read.rs`, `src/parity.rs` at `origin/main`.
- Consumer grep: `conveyor`, `agent`, `care-bus-agents`, `commonpractice` and gitops-production
  for the service's hostnames (no direct match — conveyor addresses the service through its
  action engine and an env-configured URL) and for the Python resource prefixes
  (`api/workspaces`, `api/graphs`, `api/security/`, `api/repositories` — only conveyor's
  design/parity data). The only caller found is conveyor's `coding_jobs.*` pair.
- Retirement: gitops commit `e4dfe96659` (PR #5340) — the fleet's manifests, namespaces, routes
  and four databases were deleted; the PR records the owner ruling that the parity oracle is
  forgone.

## Not this lane

The ten Python repositories are still public and unarchived (dependabot pushes to them on
2026-12-11/12/14). They should go through the owner's retire procedure
(`retire-python-repos-archive-and-republish`: rename to `<repo>-archive`, transfer to
`nonagenticai-archive`, publish a cleaned public repo under the original name).
