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
  historical size of the surface that was 11 routes at the 2026-12-14 audit and has since grown
  with the route families recorded below. The T13 gate ("a development job calls
  coding through the broker") is recorded closed in the programme file while no seeded flow
  dispatches one, and T6 is marked "NOT built".

## Service-by-service map

Status legend: **ported** = a job kind or route does the work; **partial** = an equivalent exists
but does less; **intentionally replaced** = a different deterministic design replaces the Python
behaviour; **stub** = accepted and answers `unsupported`; **absent** = no equivalent; **n/a** =
library.

### coding-containers (workspaces, port 8691)

| Family (routes) | Rust status | Verdict |
|---|---|---|
| Workspace lifecycle: list/create/get/status/delete, mkdir/touch/write-file/files/search/move/delete (`/api/workspaces/*`) | **ported** — `/api/workspaces/*` routes (`src/routes/workspaces.rs`) create, read, search, apply, import, diff and delete workspaces; `apply` includes `mkdir` and directory-prefix `move`/`delete`; a job consumes `source: {kind: "workspace", id}` and runs in one ephemeral Pod | **ported** |
| Workspace git: status/diff/commit/restore/branch/fetch/push | **ported** — `POST /api/git/{status,diff,commit,restore,branch,push,fetch}` (`src/routes/git.rs`, `src/workspace_git.rs` via `src/git/{state,fetch,remote}.rs`). Git state is metadata over durable workspace revisions in Postgres (branches → commits → revision, remote base/last push), no local checkout; `push` is explicit, requires the output allowlist (public or private), refuses protected/default branches and a remote head the branch does not contain; `fetch` requires the source allowlist and keeps the real upstream commit and its parents | **ported** |
| `install-dependencies`, `dependency-status`, `package-upgrade`, `package-modify` | **ported** — `/api/packages/*` (`src/routes/packages.rs`, `src/packages/`) exposes deterministic status/inventory and manifest add/remove/replace edits (Cargo, Python, JS/TS), install via a bounded `command` job, in-range upgrade via `dependency_upgrade`; `/api/packages/upgrade/{major,cve}` accept explicit edits but registry/advisory lookups return `unavailable` with a reason (no registry/advisory source); `/api/packages/system/{known,detect,dockerfile,ci,script}` generate deterministic system-dependency text (Dockerfile, CI, shell install script for `apt-get`/`apk`/`dnf`/`yum`/`brew`/`pacman`/`zypper` from explicit safe package names or workspace detection; nothing is executed) with honest `unavailable`/`no_known_matches`/`degraded` states | **ported** (workspace package routes) |
| `exec`, `exec/async`, `exec/jobs/{id}` (arbitrary allowlisted command) | **partial** — the runner runs compiled-in plans (`src/runner/mod.rs`) plus the bounded `command` job kind; interactive execution exists only inside opt-in, TTL-bounded session Pods (`POST /api/sessions/exec`, allowlisted argv, no shell) | **ported as sessions / command kind** |
| `execute-agent` (Claude Code / Codex), `agent-capabilities` | **absent** | **drop** — conveyor runs agents itself |
| `repos` (secondary read-only repo) | **ported** — multi-source jobs, 1–8 named sources | **ported** |
| `services` (background workspace services start/probe/stop), container health routes, `validation/multi-line-code-snippet` | **partial** — session Pods start/list/stop/probe allowlisted long-running services (`POST /api/sessions/services/*`); snippets are statically validated by `/api/validation/snippet` and `/api/validation/snippets` (tree-sitter; no execution); there are no implicit long-lived workspace containers and the runner still starts throwaway PG/Redis for `test`/`check` | **ported for sessions; container health dropped** |

### coding-github (port 8692)

| Family | Rust status | Verdict |
|---|---|---|
| Repo read: file/tree/`get-repository`/`get-branch`/`compare*` | **ported** — `repo_tree`/`repo_file` job kinds and `POST /api/github` gateway reads (`repos_get`, `repos_list`, `branches_list`/`get`, `commits_get`/`files`/`compare`, `pulls_get`/`files`/`list`, `repo_tree`, `repo_contents`, `code_search`) over the source allowlist with the App token | **ported** |
| Delivery: `fork`, `create-upstream-pr`, `apply-changes`, `create-pull-request`, `mark-pull-request-ready`, `update-pull-request-body` | **partial** — `github_op` creates/updates a branch + PR from an overlaid tree (`src/deliver.rs`) with `branch`, `commit_message`, `body`, `draft`, `mark_ready`, `prune`, `root` and include/exclude filters; no fork | **ported** (no fork) |
| `validate-pull-request` (security/performance/quality/comprehensive) | **partial** — `POST /api/validation/pr` (`src/git/pr_validation.rs`) computes a deterministic rule-based PR validation over two workspace revisions: diff, changed files/symbols, symbol-outline AST diff and public API breaking-change detection, graph impact, deterministic security/logic-safety/performance/maintainability analyzers, richer test-coverage correlation, documentation-sync and stale-reference checks, test recommendations and score; no network, no model semantic review (`semantic_review.performed = false`) | **ported (rule-based)** |
| `pr-actions/*` callbacks, `webhooks/webhook` receiver | **partial** — `POST /api/webhooks/github` verifies the GitHub `X-Hub-Signature-256` HMAC over the raw bounded body, stores deliveries idempotently by delivery id in `github_webhook_events`, and `POST /api/webhooks/list` lists them tenant-scoped; `pr-actions/*` callback automation is absent | **webhook intake ported; callbacks dropped** |
| Issues/PRs API: get/list/comment/labels/close/merge/pr-checks/list-pr-files/list-workflow-runs | **ported** — `POST /api/github` typed gateway (`src/github_gateway.rs`, 94 closed operations): issues/labels/assignees/milestones, branches/commits/compare, pulls/reviews/checks/merge, Actions runs and workflows, `repos_get`/`repos_list`, with bounded diff reads; reads need `CODING_SOURCE_REPOS`, writes `CODING_OUTPUT_REPOS`, merge/workflow `CODING_GITHUB_ADMIN_REPOS` | **ported** |
| `ci-wait`, `ci-wait/{id}` (durable wait for PR checks) | **ported** — `ci_wait` job kind (worker-side, no Pod) polls GitHub check runs and Actions runs for a PR or commit to terminal state or timeout; missing checks never report success | **ported** |
| `internal/github/clone-token` | **absent** — the worker mints installation tokens internally and never exposes one | **drop** |
| `create-rust-target-repo` | **ported (generalised)** — `repo_create` job kind creates a repository (`auto_init: true`) in a `CODING_CREATE_ORGS` organisation via the GitHub App; no Rust-specific scaffolding | **ported** |

### coding-security (port 8693)

| Family | Rust status | Verdict |
|---|---|---|
| `scan/{container}` (sync/async/quick/report), `analyze-vulnerabilities`, `sbom/*`, `scan/{container}/image` | **ported** as job kinds `scan`, `analyze`, `sbom`, `sbom_vulns` (syft+grype) and `image_scan` (image or Dockerfile base-image tree); workspace routes `/api/security/{scan,scan/quick,scan/async,scan/results,scan/stored,report}` run the in-process regex engine and async task store, while the runner job kinds `scan`/`analyze` carry the real toolchain (betterleaks, cargo-audit/pip-audit/trivy, semgrep, syft/grype) | **ported** |
| `dependencies/*` read (inventory, outdated, vulnerable, report) | **ported with explicit degradation** — job kinds `scan` dependency check, recursive multi-ecosystem inventory (uv/poetry/Pipenv/conda, npm/yarn/pnpm/bun, Cargo, Go, Maven/Gradle, NuGet, composer, Bundler), `analyze` dependency inventory, `dependency_upgrade` lookup; workspace routes `/api/dependencies/{inventory,outdated,vulnerable,report}` give a deterministic in-process inventory, and `outdated`/`vulnerable` always return an explicit `degraded` record with a reason (no registry/advisory source is configured — never "up to date" or "clean") | **ported** |
| `dependencies/*` write (`upgrade`, `upgrade-major`, `upgrade-cves`, `add`, `remove`, `replace`) | **partial** — `/api/packages/*` (`src/routes/packages.rs`, `src/packages/`) implements deterministic manifest add/remove/replace and status, installs through a bounded `command` job, in-range lockfile upgrade through `dependency_upgrade` apply; `dependency_upgrade` with `input.upgrade {apply: true, mode: "latest"}` (aliases `all`/`major`) bumps every outdated direct dependency to its newest stable release for Rust (`Cargo.lock`), Python (`uv.lock`), JavaScript/TypeScript (`package-lock.json`/`pnpm-lock.yaml`/`bun.lock`) and Go (`go.mod`), rewriting manifest constraints and the lockfile and reporting the outdated list plus changed files (C/C++, Java and C# answer `unsupported`); `upgrade/major` and `upgrade/cve` apply only caller-supplied `new_constraint`/`target_version` edits and otherwise return `unavailable` (no registry/advisory source); manifest edits are validated and advance the workspace revision | **ported with explicit unavailable lookups** |
| `validate` snippet, `sandbox-config/*`, `patterns`, `system/*` (detect/generate-script/dockerfile/ci-config/list-known) | **ported (deterministic rule engine)** — `/api/security/patterns`, `/api/security/validate` (snippet or workspace tree), `/api/security/sandbox-config`, `/api/packages/system/{known,detect,dockerfile,ci,script}` (`src/security/{rules,filters,inline,sandbox,scan}.rs`, `src/packages/system_deps.rs`). Validation is an in-process compiled-in regex catalog (no execution, data-flow, type or exploitability analysis); degraded/truncated validation is never `is_safe`; sandbox config is an advisory recommendation only (never enforced); system dependency detection/generation is deterministic over manifest names/imports/includes, not an OS package scan. `system/script` generates an install script for `apt-get`/`apk`/`dnf`/`yum`/`brew`/`pacman`/`zypper` (apt alias accepted; pacman/zypper require explicit packages because the mapping table has no names for them), validates package names to safe forms, and reports `unavailable`/`no_known_matches`/`degraded` honestly; it never executes anything | **ported (documented limits)** |

**Security-detector parity (WS2-A2).** The Python false-positive pipeline is ported into the in-process engine (`src/security/filters.rs`, `src/security/inline.rs`): counted suppressions by reason (`inline_suppression` for `nosec`/`noqa`/`allowlist secret` comment markers only — never inside string literals, `assert_in_tests`, `credential_label` for source labels/enum values/template references and the narrower dotenv placeholder rule, `object_id`, `sql_constant_interpolation` proven from the module AST, `test_path_downgraded` with provider-secret exceptions and bare-PEM handling), exposed on scan results and `/api/security/validate` as `suppressed`. The bounded tree-sitter Python AST pass resolves import aliases and flags dangerous calls/references, SQL build taint, deserialization, dynamic import/access, reverse shell, native loading and destructive OS calls; the generic high-entropy secret rule is bounded to 200 matches and 512-byte literals and redacts the value. The regex catalog adds the Python vulnerability classes for Log4Shell, Spring4Shell, LDAP injection, XML external entity/injection, race/TOCTOU, CSRF-disabled and timing comparison (SEC040–SEC046). `/api/security/validate` computes the Python `security_level` risk thresholds (relaxed 80, standard 50, strict 20) and blocking categories (`blocking_reasons`), while `is_safe` remains strict (never safe with findings or degraded analysis; AST node budget degradation is reported). Remaining external-engine territory: the full bandit/semgrep/detect-secrets rule sets and any data-flow/semantic analysis (still run only by the runner job kinds), Java/JS alias-resolving AST passes beyond the regex table, dependency advisory/CVE lookups (explicitly degraded in-process), and container/image scanning.

### coding-repo-jobs (port 8695)

| Family | Rust status | Verdict |
|---|---|---|
| Durable bulk upgrade queue (`/api/repo-jobs/*`) applying upgrades across owned repos and driving a draft PR | **partial** — `dependency_upgrade` is a per-job lookup, an `apply: true` lockfile rewrite (`mode: in_range`), or a `mode: "latest"` bump (Rust, Python uv, JavaScript/TypeScript npm/pnpm/bun and Go) that rewrites manifest constraints and the lockfile and reports outdated findings; `/api/packages/*` adds manifest edits; `github_op` delivers a tree as a PR/draft | **fold** into those kinds and package routes; the queue itself is conveyor's flow orchestration |

### coding-testing (port 8689)

| Family | Rust status | Verdict |
|---|---|---|
| Test execution (`/api/tests/*`, `/api/tests/execute/*`, language executors, workspace runs) | **ported** — `test`, `check`, `lint`, `build`, `format` and `lock` kinds with `rust`/`python`/`js`/`go`/`c`/`java`/`csharp` profiles, coverage for every profile (Gradle Java coverage writes the runner-owned `.coding-jacoco.init.gradle` init script to enable the JaCoCo XML report; Python coverage injects `pytest-cov` with `uv run --with pytest-cov`), bounded `list_tests` for rust/python/go/c/csharp/js/java (Makefile-only C answers `unsupported` at run), JS `test_filter`, Java/C#/Go `integration` + `build_args` plans, bundled JS eslint/prettier/tsc fallbacks, and `evaluate` options `coverage`/`list_tests`/`race` under `evaluate.kind: test`; plans and parsers are covered by unit and fake-tool tests, while real toolchains run in the kata runner image, not on the CI host | **ported** (guarded integration) |
| Results store/history/archive, orchestration suites and plans | **ported** — `/api/testing/*` (`src/routes/testing.rs`, `src/testing/`): static discovery, job-backed `tests/run`, `coverage/run`, `tests/list`, `tests/batch`, durable bounded suite DAGs (`suites/*`, `execute`/`runs/advance`), test history/metrics/trends/select/impact/flaky/recommendations, report parsers, and `/api/quality/{check,history,trends}`; job runs ingested from failure-only reports keep `cases_complete: false`, and suites are poll-driven | **ported** |
| AI test insights (`/api/tests/ai/*`, 26 routes) | **intentionally replaced** — `/api/evidence/{insights,test_failure,bug_hunt,architecture_classification,similarity}` assemble bounded, versioned `coding.evidence/1` bundles and `/api/annotations/*` stores append-only tenant-scoped annotations (`note`, `review`, `proposal`, `evidence`); no LLM call, no generated prose/fix/verdict | **replaced by evidence bundles + annotations** |
| Parity harness (`/api/parity/*`: openapi, schema, behaviour, perf) | **implemented (perf refused)** — `parity_openapi` (`src/parity.rs`), `parity_schema` (`src/parity_schema.rs`) and `parity_behaviour` (`src/parity_behaviour.rs`); `parity_perf` refused at create (`parity_perf` has no consumer). Pure diff/migration-detection and CLI behaviour tests always run in CI; the Postgres 19/Redis integration tests print an explicit `SKIP` when those binaries are absent | **done** — backlog item 1 |

### coding-gateway (port 8687)

`/api/graphs/*` (graph DB `code_graph`), `/api/cache/*`, `/api/grammars/*`, `/api/visualization/*`,
`/api/health/metrics/*` (centrality, rankings, multi-language parser stats), `/api/validation/*`
(entity-consistency checks), `/api/jobs` (Kubernetes pytest jobs), reverse proxy and WebSocket proxy
to the other services, aggregated `/openapi.json` + `/docs`. **Dropped:** the graph database
(`code_graph`), cache, grammar store, visualization and metrics services, Kubernetes pytest
orchestration, reverse proxy and WebSocket proxy — these were the multi-service product gitops
#5340 retired. **Re-established statelessly in this service:** graph/architecture/diagram/
traceability/impact (`/api/workspaces/*`, `src/intelligence/`), combined project graph/stats/
architecture (`/api/projects/*`), validation/reference/consistency/architecture-rule/stats routes
and extended analysis (`/api/validation/*`, `/api/analysis/*`, `src/intelligence/{validation,
stats,rules,analysis_ext}.rs`), and `/docs/openapi.json` for its own single document (PR #59).
No graph DB or long-lived cache exists.

### coding-analysis (port 8688)

Tree-sitter static analysis across 8 languages (`/api/analysis/*` 6 sub-routers, `/api/analysis/graphs/*`,
`/api/analysis/visualization/*`, `/api/bug-hunter/*`, `/api/quality/*` + WS). **Ported
statelessly:** `analyze` families (`structure`, `complexity`, `duplication`, `dependency`,
`quality`, `hunts`), workspace tree-sitter symbols, `/api/validation/*`, `/api/analysis/*`
(API surface, data models, entrypoints, service graph, call graph, docs), `/api/quality/*`,
code intelligence (`src/intelligence/`), the pure-Rust `contract` job scanner (`src/contracts/`,
modes `check`/`dead_surface`/`flow`/`graphql`, runs in the runner Pod), and the `hunt`
job kind (`src/hunt/`) — a **new deterministic** line-based bug-hunter implementation with
stable fingerprints and recheck against a baseline (no model, network or process execution).
**Dropped:** the long-lived code-graph engine, visualization and quality WebSocket streams — no
estate consumer (quality history/trends are now stored per tenant and served by `/api/quality/*`).

### coding-ai (port 8690)

LLM-backed insights, failure analysis, test recommendations, architecture classification
(`/api/ai/*`, 21 routes; all traffic through `worker_management`). **Intentionally replaced, not
ported** — `/api/evidence/*` returns deterministic `coding.evidence/1` bundles (insights, bug
hunt, test failure, architecture classification facts with a closed ArchiMate 3.2 schema,
structural similarity) and `/api/annotations/*` records append-only annotations/proposals; no
LLM call, prompt, generated prose, model verdict or generated fix exists (`src/annotations/`).
Conveyor and inference-router own the estate's LLM path.

**LLM-only guards intentionally not ported.** `coding-ai`'s honesty and grounding guards (for
example `test_ai_analysis_router_honesty.py`) protect generated-prose and model-verdict paths that
do not exist here: this service makes no model call, builds no prompt and returns no model
verdict or generated fix, so there is no model-facing surface to guard and those tests are
deliberately not ported. The equivalent deterministic invariants are enforced instead by the
evidence bundle `ai_boundary` (`generated_prose`, `model_verdict`, `generated_fix` and
`external_model_call` are always `false`), `missing`/`degraded` signal statuses that are never
fabricated as `available`, closed-set ArchiMate proposal validation with `source_refs` grounded
against the pinned workspace tree when one is available (abstaining honestly for job targets with
no pinned revision), and test history where a run that executed zero tests is `not_run` and never
counted as a pass.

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
   `root`, `prune`, `allow_moved_base` and `expected_head`, and `src/deliver.rs` honours them (including multiple outputs).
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
- multi-language internal import resolution in `src/intelligence/imports.rs`: JS/TS relative
  specifiers, `tsconfig`/`jsconfig` `paths`/`baseUrl` (including relative `extends`) and workspace
  `package.json` packages; Go module paths to non-test package files; Rust crate/mod/`use` groups;
  Java declared packages and wildcards; C# namespaces, `using`/`using static`/aliases and
  fully-qualified references. Non-literal dynamic imports and possibly-internal imports that
  resolve to no file are recorded as explicit `graph.import_issues`; every architecture rule whose
  scope contains such an importer reports `not_computed`, never `pass`;
- programmatic UML/architecture diagrams (`coding.diagram/1`) as conveyor-uml JSON
  (`conveyor-uml-2.5.1-v1` profile: class, package, component, sequence, use_case) and Mermaid /
  PlantUML / DOT text, deterministic and anchored to code;
- an architecture bundle (`coding.architecture/1`), BDD `@verify` scenario↔test traceability with
  caller anchor resolution (`coding.traceability/1`: ArchiMate/BPMN/UML/BDD ids → code anchors,
  `matched|missing|ambiguous`), and change impact (`coding.impact/1`).

The code graph is job/workspace-scoped and stateless (no long-lived container, no graph database);
retired orchestration, AI-insight, realtime and IDE surfaces remain out of scope.

## Route-family implementations (2026-12-18)

The workspace-facing families from the retired fleet now exist in Rust, all tenant-scoped through
`X-Tenant-Id`, registered in `src/lib.rs` and covered by the action catalog:

- **Workspace git** — `/api/git/{status,diff,commit,restore,branch,push,fetch}` and
  `/api/validation/pr` (`src/workspace_git.rs`, `src/git/{state,fetch,remote,pr_validation}.rs`).
  Branches/commits map to immutable workspace revisions in Postgres; there is no local git
  worktree. `push` is the only remote write, requires `CODING_OUTPUT_REPOS`, a private target,
  and refuses protected/default branches, a remote head the branch does not contain, a remote branch
  that was reset, an unfinished merge and an inexact import; `fetch` requires
  `CODING_SOURCE_REPOS`. PR validation is deterministic and rule-based, with no semantic model
  review.
- **Sessions** — `/api/sessions/*` (`src/sessions/`, migration `0018_sessions.sql`): opt-in
  (`opt_in: true`), TTL-bounded sandbox Pods holding one pinned workspace revision, with
  allowlisted `exec` (Kubernetes exec subresource, no shell), service start/list/stop/probe,
  explicit edits synced back as a new revision, verified teardown and a reaper. An expired or
  unverified teardown is reported honestly, never hidden.
- **Packages** — `/api/packages/*` (`src/packages/`): deterministic manifest inventory and
  add/remove/replace edits for Cargo, Python and JS/TS, bounded install via the `command` job,
  in-range lockfile upgrade via `dependency_upgrade`, and system-dependency detection/generation
  (`/api/packages/system/{known,detect,dockerfile,ci,script}`). `system/script` generates a
  deterministic shell install script for `apt-get`/`apk`/`dnf`/`yum`/`brew`/`pacman`/`zypper`
  from explicit validated package names or workspace detection, with honest
  `unavailable`/`no_known_matches`/`degraded` states. `upgrade/major` and `upgrade/cve` apply
  only caller-supplied `new_constraint`/`target_version` edits; registry freshness and advisory
  lookups return explicit `unavailable`/degraded responses. Generated system text is a
  recommendation, not an executed install.
- **Testing and quality** — `/api/testing/*` and `/api/quality/*` (`src/testing/`): static
  discovery, job-backed test/coverage/list/batch execution, durable suite DAGs advanced by polls,
  run history/metrics/trends/selection/impact/flaky detection/recommendations, report parsers,
  and weighted quality scores with persisted history. History ingested from failure-only job
  reports marks `cases_complete: false`; missing signals are never counted as perfect.
- **Validation and analysis** — `/api/validation/*` and `/api/analysis/*`
  (`src/intelligence/{validation,claim_references,claim_consistency,snippet_binding,analysis_ext,
  stats,rules}.rs`): tree-sitter syntax checks, static reference/consistency/architecture-rule
  checks, graph statistics (bounded centrality), API surface, data models, entrypoints, service
  graph, call graph and documentation. Claim verification adds tri-state file/function/class
  references (with dotted module resolution, inheritance/re-export walking and explicit
  blockers), structural description consistency with `semantic: not_computed`, composite
  `/api/validation/code` (`syntax`/`imports`/`lint`/`tests`), and static Python snippet import/symbol
  binding against the workspace tree (no execution). Parse failures and unsupported inputs are
  typed non-valid/`not_computed` results, never passes.
- **Security and dependencies** — `/api/security/*` and `/api/dependencies/*`
  (`src/security/`): an in-process compiled-in regex rule catalog and workspace scan/grading
  engine, advisory sandbox recommendations, and deterministic dependency inventory. The workspace
  `dependencies/outdated` and `dependencies/vulnerable` routes are **always explicit degraded**
  (no registry or advisory source is configured in this service); the runner job kinds `scan`,
  `analyze`, `sbom`, `sbom_vulns` and `image_scan` carry the real toolchain. Grading fails
  closed on degraded/truncated scans.
- **Contracts** — `contract` job kind (`src/contracts/`, `src/runner/contracts.rs`): a pure-Rust
  scanner running inside the runner Pod with modes `check`, `dead_surface`, `flow` and `graphql`
  returning `coding.contracts/1`. No subprocess, network or LLM; parse errors/truncation can
  never read as a clean pass. A single-source job carries the typed bounded report in
  `result.contracts`; multi-source jobs keep each source's report on its check `output_tail`.
  `src/routes/contracts.rs` serves `POST /api/contracts/scan` (202 `Job`, built on the shared job
  submission path) and `POST /api/contracts/capabilities`; `/api/capabilities` advertises
  additive `contract_modes` and `runner_capabilities.contract`; `CODING_RUNNER_CONTRACT` is the
  pre-Pod sandbox gate (off -> refused `sandbox_not_configured`).
- **Hunt** — `hunt` job kind (`src/hunt/`): a new deterministic, line-based bug-hunter
  implementation for Rust/Python/JS/Go/C/Java/C# with normalized findings, stable fingerprints
  and `recheck` against a baseline job (new/fixed/unchanged). No model, network or process
  execution; findings metadata only.
- **Annotations and evidence** — `/api/evidence/*` and `/api/annotations/*`
  (`src/annotations/`, migration `0022_annotations.sql`): bounded, versioned `coding.evidence/1`
  bundles and append-only annotations (`note`, `review`, `proposal`, `evidence`) with explicit
  supersede and soft delete; ArchiMate proposals are validated against the closed schema and their
  `source_refs` are grounded against the pinned workspace tree on create/supersede when one is
  available (job targets without a pinned revision abstain honestly).
  **No LLM call is made**: these intentionally replace `coding-ai` rather than porting it.
- **Webhooks** — `POST /api/webhooks/github` and `POST /api/webhooks/list`
  (`src/routes/webhooks.rs`, migration `0020_github.sql`): HMAC-SHA256 verification over the raw
  bounded body, idempotent storage by delivery id, tenant-scoped listing. No PR callback
  automation is triggered. `/api/webhooks/github` is a GitHub-to-server signed callback and is
  deliberately not exposed as an action-catalog entry; `/api/webhooks/list` is catalogued.
- **Projects** — `/api/projects/*` (`src/project_store.rs`, `src/projects.rs`, migration
  `0015_projects.sql`): tenant-scoped groups of workspace repositories with combined graph
  (`coding.project_graph/1`), statistics (`coding.project_stats/1`) and architecture collection
  (`coding.project_architecture/1`); cross-repository edges come only from declared manifest
  package dependencies, never similarity or filename guessing. Deleting a project never deletes
  its workspaces. All nine routes are catalogued (`projects.create`/`list`/`get`/`delete`/
  `add_repo`/`remove_repo`/`graph`/`stats`/`architecture`).
- **Catalog, CLI and job context** — the action catalog now holds 325 entries (groups: `github`
  117, `contracts` 6 incl. `contract.scan`/`contract.capabilities`, `packages` 13 incl.
  `packages.system_script`, `projects` 9, etc.) with `edits` and `test_cases` field kinds;
  `POST /api/webhooks/github` stays deliberately not catalogued. The CLI reaches the catalog
  (`coding actions list|show`, `coding action <id>`, built through `POST /api/actions/build`;
  primitive flags, complex fields via `--input`, destructive `--confirm`, job `--wait`, exit
  codes 0/1/2/3/130, token chain `--token`/`CODING_TOKEN`/`CODING_GATE_TOKEN`/`git config
  coding.token`). Jobs carry optional display-only `context` (`project_id`, `project_name`,
  `repo`, `action_id`, `workspace_id`; migration `0023_jobs_context.sql`), never used for
  authorization or execution, and `/api/jobs/list` filters by `project_id`/`action_id`.
  Workspace `read`/`blob` (and MCP `read_file`/`workspace_blob`) accept an optional historical
  `revision`. Workspace dependency `outdated`/`vulnerable` remain explicit degraded (no registry
  or advisory source).

Intentionally dropped remains: `fork`, arbitrary shell/long-lived implicit workspace containers,
the graph DB/cache/grammars/visualization/WebSocket product surfaces, LLM-backed AI routes
(replaced by evidence bundles + annotations), realtime WebSocket gateway, internal clone-token
exposure, and container health routes.

## Closure audit (Rust-only, 2026-12-20)

`closure_audit` is a worker-side kind added in the Rust service with no Python counterpart:
`mode: snapshot` captures closed issues, closed PRs, comments for completed issues (one page of
up to 10 comments per issue, 1000 chars each; issue bodies up to 100000 chars so a Definition of
Done at the end of a long body survives), changed paths and marker-bearing added lines from an
allowlisted repository as a deterministic `coding.closures/1` document. Closing links come from
closing keywords in the pull title/body and, for completed issues still unlinked, GitHub's
`closedByPullRequestsReferences` GraphQL field (a read-only query). Pull files are read only for
merged PRs that close a completed issue; pull comments are not read because no rule uses them.
Any cap sets a named `truncated_sections` entry (`issues`, `pulls`, `open_issues`, `comments`,
`files`, `links`, `bodies`). `mode: audit` (the default) is a pure rule engine (rule set `v5`)
over that snapshot and a source tree producing `coding.closure_audit/1` findings; `recheck`
compares finding fingerprints against a completed audit job. `input.closure_audit` accepts the
snapshot inline or by `snapshot_job_id` (a completed snapshot job of the same tenant), never
both. A git source materialises the repository's complete path listing plus only the contents
the rules read (pull files with marker lines and `.github/ISSUE_TEMPLATE/**`), so a large repo
(conveyor: 23k files, 438 MB) is not downloaded whole; listing truncation is reported as
`source_truncated`. Rules are lexical/structural: `closure.no_merged_pr`,
`closure.unmerged_pr`, `closure.unchecked_dod`, `closure.unfilled_dod`,
`closure.detached_deferral`, `claim.missing_path`, `code.stub_in_claimed_path` and
`gate.softened_gate`, classified `confirmed`, `tracked_debt` (an open tracking issue is named)
or `unverified` (the snapshot or tree was truncated, so an absence claim cannot be confirmed).
`closure.unchecked_dod` ignores checklist lines derived from the repository's issue templates
and checklists sitting beside a filled per-`@verify` evidence table; `closure.detached_deferral`
excludes `Out of scope`/`Non-goals` sections. `claim.missing_path` skips paths named in a
semicolon/sentence clause that promises deletion/retirement or asserts negative existence
(`never writes`, `no ... exists`, `does not exist`), and paths named in illustrative Gherkin
`Given`/`When` clauses; suppression is clause-scoped rather than dropping every path on the
line. `claim.missing_path` reads promised paths from `issue.body`, and classifies with the
same text-dependent rule: when `truncated_sections` names `comments` or `bodies`,
comment/body-dependent findings (`claim.missing_path`, `closure.unchecked_dod`,
`closure.unfilled_dod`, `closure.detached_deferral`) classify `unverified` rather than
`confirmed` unless an open tracker makes them `tracked_debt`. The measured precision table,
residual false-positive classes and an excerpt-basis regression fixture recording all 14
verified real findings as per-finding cases (2 `closure.detached_deferral` + 12
`closure.unchecked_dod` across 10 issues) live in
`tests/fixtures/closure_audit/calibration.json` and `tests/closure_audit.rs`; the fixture
replays excerpts, not the full 1,586-issue snapshot plus conveyor tree. Known limits: a
manual close with no GitHub link and no closing keyword remains a finding; PR review-comment
threads are not captured; a snapshot larger than the 64 MiB cap has its cuts recorded in
`truncated_sections` rather than persisted as an artifact.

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
