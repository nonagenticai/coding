# coding — clean-code analysis, snippet hallucination detection and the development tool surface: validated architecture and design

**Status:** design of record — validated against `nonagenticai/coding` `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063` (2026-12-24). Nothing in this document is implemented yet.
**Parts:** Part I (§1–§5) — clean-code analysis families and snippet hallucination checks. Part II (§6–§11) — the **development tool surface**: dev-environment containers, GitHub issue/PR lifecycle, CI bridge, workspace git parity and per-tenant GitHub access, so that Claude Code sessions and conveyor can do all work on any GitHub repository through the coding app alone (no bash, git or gh CLI).
**Companion documents:** [ROADMAP.md](ROADMAP.md) · [stories/](stories/) (U1–U15 unit contracts: user story, Gherkin `@verify`, INVEST DoR, per-scenario DoD) · [features/](features/) (Gherkin feature files) · diagrams in [`docs/design/architecture/diagrams/`](../../design/architecture/diagrams/).

## 1. Context and operating model

`coding` is one Rust crate with several faces (`docs/ARCHITECTURE.md`): `coding serve` (HTTP API and `POST /mcp`), `coding worker` (queue consumer, one kata Pod per job), `coding-runner` (in-Pod executor), the `coding` CLI, the `coding-mcp` stdio adapter, and the SvelteKit web console in `web/`.

**What the app is (owner direction 2026-12-24).** The coding app is **not** a workflow management tool. It loads a repository into a workspace, runs deterministic analysis (in a Pod/worker) and serves the analysis output and the current loaded workspace state (read/search/edit/diff/revisions/git/commit/push) to any holder of the licence token through REST, MCP, the web console and conveyor. A workspace is the shared unit of work: operations are sequential and idempotent (`expected_revision` optimistic concurrency; idempotency keys on workspace edits and jobs), commit/push is available at any point, and workspace creation/selection is an option for every caller of the same licence token. There are **no workflow objects** (no lanes, findings lifecycle, claims, sessions, approvals) and **no session identity**.

**What triggers this design.** A clean-code refactoring request on `netcare/planningstool-videoafspraken` asks the app to support five clean-code aspects:

1. no duplication of code — already covered by `analyze` family `duplication` (engine `coding-duplication/6`, exhaustive + resumable discovery, gate, artifact) and the `redundancy` job kind;
2. clean design and clean, strongly typed function definitions — missing;
3. clean data architecture and design — missing;
4. clean code comments and documentation — missing;
5. clean tests and sufficient coverage — partially present (coverage parsing, history, flaky detection); missing coverage gates, patch coverage and test-quality rules.

The owner also corrected the scope of "agent error detection": it means **hallucination detection** — an agent submits/posts a code snippet for a file in the loaded repository and the app checks statically whether that code contains errors. Running tests against a proposed edit is **not** part of snippet validation; it goes through the existing `evaluate` / `test` job path, where an updated or extended test file is simply part of the proposed edit batch.

**Prior art reviewed (Python `coding-*` services, archived 2026-12-22).** The Python services already had: a `ReferenceValidator` and `PackageReferenceValidator` (file/function/class references, code-snippet import/call/class checks with similar-name suggestions), a deep analyzer (docstrings, parameter count, nesting depth, long functions, circular imports, wildcard imports), a documentation validator with coverage thresholds, a static test-coverage heuristic, deterministic fix-rule suggestions, and a workspace-container `multi-line-code-snippet` route with optional execution. Some deterministic reference machinery is already ported to Rust (`src/intelligence/validation.rs`, `src/intelligence/claim_references.rs`, `src/intelligence/snippet_binding.rs`), but the workspace reference check is a name-only scan (§2.1) and is **not** a scope-aware resolver — §3.1 states exactly what must be built.

## 2. Verified baseline (current state at `main@cd1941f`)

### 2.1 Snippet validation today

| Item | State | Evidence |
|---|---|---|
| `POST /api/validation/snippet` | Exists; request is `{language, code, id?}` | `src/routes/validation.rs:355` (`:346` doc comment), `SnippetRequest` `:100-109` |
| `POST /api/validation/snippets` (batch, ≤32 items, ≤512 KiB) | Exists; item is `{name?, language, code}` | `src/routes/validation.rs:388`, `SnippetItemRequest` `:115-126`, `SnippetsRequest` `:128-140` |
| Syntax check | Tree-sitter parse per language; parse failure and unsupported language are typed non-valid reports, never passes | `src/intelligence/validation.rs:306`, `:314` |
| Python import binding | Classifies imports against the workspace tree (repo/stdlib/installed/declared_not_installed/unresolved/unverifiable/not_checked) and binds `from M import N`; **takes a `file_path` but the route passes none**, so relative imports are always unverifiable | `snippet_binding::analyze_python_imports` `src/intelligence/snippet_binding.rs:142`; `resolved_relative_module` `:1404` |
| Reference checks in workspace files | `validation::check_references` is a **name-only scan**: a regex (`CALL_RE`) over each line against one global set of every symbol name declared in the scanned files, plus a fixed `CALL_BUILTINS` list. It is import-unaware and scope-unaware (no locals, parameters, `self`, block bindings), resolves no stdlib or installed-package call symbols, and reports no suggestions. Import classification (repo/external) is separate. | `src/intelligence/validation.rs:601-680`, route `/api/validation/references` `src/routes/validation.rs:664` |
| Claim reference checks (file/function/class) | Exist over workspace symbols, tri-state verdicts; validate structured claim paths/symbols, not free code | `claim_references::validate_file_reference` `:318`, `validate_function_reference` `:2717`, `validate_class_reference` `:2751` |
| Symbol outline / call graph / graph | Workspace symbols route; `/api/analysis/call-graph`, `/api/analysis/api-surface`; graph job kinds. Outline `Symbol` carries a `signature` truncated at `MAX_SIGNATURE_BYTES = 200`; graph edges carry `EdgeKind::{Calls, Verifies, Imports, Contains, …}` and a `Confidence` | `src/routes/workspaces.rs:1907`, `src/routes/validation.rs:809,946`, `src/symbols.rs:27,35-45`, `src/intelligence/graph.rs:18,208,238` |
| Execution of a proposed edit | `JobKind::Evaluate` with `EvaluateSpec {changes, expected_revision, profile, kind: check\|test\|lint\|build}` applies edits to an ephemeral copy and runs the plan | `src/domain.rs:630-650`, `JobKind` enum `src/domain.rs:16` |
| Catalog / MCP action | `validation.snippet`, `validation.snippets`; builders take language/code(s), id | `src/action_catalog/analyze.rs:720,740,1119,1147` |

**Gap.** No `path` (so no target-file context, no language inference from path, no relative-import resolution); no scope-aware reference/call checking of the snippet against the workspace; no "snippet as file" comparison; no nearest-name suggestions for unresolved names; no response contract that carries a verdict.

### 2.2 Analysis families today

`AnalyzeFamily` is a closed enum of six variants — `Structure`, `Complexity`, `Duplication`, `Dependency`, `Quality`, `Hunts` (`src/domain.rs:707-738`) — with per-ecosystem applicability and dispatch in `src/runner/analysis.rs:123-210`, `:397-575`. Each family returns an `analysis[]` item with a check status, metrics, findings and coverage; duplication adds a gate verdict, a contract version (`coding.duplication/6`) and artifact delivery. `AnalyzeSpec` (`src/domain.rs:1027-1036`) carries only `families`, `scope` (path/glob/language) and `duplication` options — **no coverage report, no base revision or changed-line set, no test-history input**.

| Existing capability | Evidence |
|---|---|
| Structure, complexity, duplication, dependency, quality linters, hunts (+ hunt recheck) | `src/runner/analysis.rs`, `src/hunt.rs`, contract kinds in `src/domain.rs` |
| Data models, API surface, entrypoints, service graph, call graph, docs generation | `/api/analysis/api-surface` … `/api/analysis/docs` (`src/routes/validation.rs:809-1027`) |
| Architecture rules from `.coding/architecture.json`; cycle/dead-code/coupling analyses in the code graph | `src/intelligence/rules.rs:760,849`; `src/routes/validation.rs:736`; graph job kinds; library modules `crate::intelligence::{graph, rules}` |
| Security scan, dependency inventory/outdated/vulnerable, SBOM, image scan | `src/routes/security.rs:935,1173`; job kinds |
| Testing: discover, tests/run, coverage/run, suites, history, metrics, trends, flaky, select, impact, recommendations. Coverage is produced by a `test` job (`input.options.coverage` → `result.coverage`); `src/testing/history.rs` is **service-side** (`sqlx::PgPool`, `AppState`) and is not reachable from the runner Pod | `src/routes/testing.rs:100-363`; `src/testing/history.rs:1-20` |
| Coverage parsers: lcov, pytest_json (coverage.py JSON), llvm_cov_json, go_coverprofile, istanbul_json, jacoco, cobertura, gcovr — **per-file and total metrics only**, no per-line hit map | `src/runner/coverage.rs:64,95,107,118`; dispatch `src/testing/parsers.rs:379-394` |
| Throwaway PostgreSQL 19 for the Pod | `src/runner/postgres.rs` starts a cluster and exports `TEST_DATABASE_URL`; it has no migration-replay or SQL-query API today |
| Contracts, parity (openapi/schema/behaviour), parity schema, diagrams, traceability, impact, redundancy | `src/contracts.rs`, `src/parity*.rs`, `src/intelligence/*` |
| Validation/consistency/architecture rules | `/api/validation/*` (`src/routes/validation.rs:1008-1027`) |

**Gap.** No `design`, `documentation`, `data_architecture` or `tests` family; no coverage threshold gate or patch-coverage; no test-quality rules; no consolidated clean-code summary; no input contract for coverage data, a base revision/changed-line set, or test history.

### 2.3 Shared workspace (already satisfied)

Workspace routes: create/list/status/tree/read/blob/search/apply/import/delete/restore/revisions/checkpoint/diff/symbols/graph/architecture/diagrams/traceability/impact (`src/routes/workspaces.rs:260-2333`); git status/diff/commit/restore/branch/push/fetch (`src/routes/git.rs:57-255`); jobs submit/status/cancel/events/list (`src/routes/jobs.rs:30-582`). Optimistic concurrency: `expected_revision` on apply/diff/restore/checkpoint (`src/routes/workspaces.rs:1069,1172,1506`). MCP exposes `workspace_open`, `workspace_use`, `workspace_list` and an explicit workspace argument on tools.

**Documented caveat (not a defect to fix here).** MCP "current workspace", aliases and derived idempotency keys live in tenant-scoped tables (`migrations/0013_mcp_http_state.sql`: `mcp_aliases`, `mcp_current_workspaces`, `mcp_idempotency`), so two callers that omit the workspace argument share the last selection. Callers pass the workspace id/alias explicitly; no session identity is added.

### 2.4 Web console today

Routes: `/login`, `/` → `/projects`, `/projects/[id]/{insights,graph,repositories,actions,files}`, `/jobs`, `/jobs/[id]`, `/jobs/[id]/artifact`, `/access`; the insights panels live in `web/src/lib/insights/{analyses,validation,security,contracts,testing,annotations}-section.svelte` and fetch through the server loader (`web/src/lib/insights/loader.server.ts`, `+page.server.ts`). No snippet-check view and no renderers for the new families.

### 2.5 Documentation today

`docs/{ARCHITECTURE,MCP,PARITY,RUNBOOK,CLAUDE-CODE-CI}.md` and `docs/evidence/`. This pack adds `docs/plans/clean-code/` and `docs/design/architecture/diagrams/`.

## 3. Target design

### 3.1 Snippet hallucination detection (static, context-aware)

**Principle.** Everything is deterministic, workspace-grounded and tri-state: `valid | issues | unverified | not_computed` with a reason; parse failure never reported as a pass; a language without resolution support reports `not_computed`, never `clean`. The snippet route **never executes** code and **never writes** to the workspace.

**Request contract extension** (same shape on `/api/validation/snippet` and each `/snippets` item):

- `path: Option<String>` — workspace-relative path of the file the snippet is for. `validate_path` guards it (`src/workspace.rs::validate_path`; an invalid path is a typed 400). When set:
  - `language` becomes optional and is inferred from the path extension when omitted (explicit language still wins);
  - the path is passed into `snippet_binding::analyze_python_imports` so relative imports resolve against the file's package (`resolved_relative_module`), turning `unverifiable` into a real classification;
  - the workspace tree is loaded once (`workspace_store::load_snapshot`, as `/api/validation/snippet` already does for `id`).
- `mode: Option<"snippet" | "file">` — `snippet` (default) or `file`; omitted with `path` still selects `snippet`. `file` means "treat the code as a proposed replacement for `path`" and requires both `path` and `id`; `mode: "file"` without them is a typed 400.
- **Response contract version.** The response gains `verdict`, `checks[]` (each `computed | unverified | not_computed` + reason) and `issues[]`. Existing syntax fields (`paths`, `language`, `valid`, `errors`, `counts`, `truncated`, …) keep their names and values. The contract id becomes `coding.snippet_check/1` (batch `coding.snippet_check_batch/1`); existing path-less callers see additive fields and an unchanged syntax sub-report, and no workspace is read when `id` is omitted. The OpenAPI schema and the `validation.snippet(s)` catalog entries are updated with `path` and `mode`.

**Checks in `snippet` mode** (`snippet + syntax + bindings + references`):

1. Syntax (existing tree-sitter parse).
2. Import/package binding (existing Python path; other languages report their existing binding status).
3. **Reference resolution inside the snippet (new resolver, not `check_references`).** `check_references` is a name-only scan (§2.1) and is not sufficient — it would flag locals, parameters, `self`, builtins and attribute calls. The snippet resolver is new code with an explicit scope model:
   - **Resolution scopes, in order:** bindings defined inside the snippet (assignments, parameters, comprehension targets, imports, defs/classes) → target-file module scope and its imports when `path` is set (outline of the current file + its import bindings) → workspace symbols reachable through the file's imports or the snippet's resolved imports (module-path aware, not a global homonym set) → a per-language builtin/keyword name list → for module-qualified references (`mod.name`), only when the receiver resolves statically to an imported module or a class/module in scope. Anything else is not resolved.
   - **Per-reference classification:** `resolved_in_snippet | resolved_in_file | resolved_in_workspace_import | builtin | import_external_unverified | unresolved`. Only `unresolved` produces an issue; `import_external_unverified` is an abstention that makes the verdict `unverified` when no issue exists.
   - **Issue shape:** `{rule: "unresolved_reference", severity, path?, line, column, name, reference_kind, suggestion?}`. Suggestions are bounded edit-distance candidates over workspace symbols of the same kind (nearest first; tie-break same directory/module, then lexicographic; at most 3). Suggestions are hints, never corrections.
   - **Fragment false-positive policy:** in `snippet` mode a reference may belong to enclosing code the snippet does not show, so `unresolved_reference` carries severity `warning` unless `mode: "file"` (a whole-file replacement), where it carries `error`. Local bindings are always resolved first, so a snippet that defines `x` never reports `x`.
   - **Language support matrix:** Python is fully supported. Other tree-sitter languages run syntax + import binding only; their reference check is `not_computed` with reason `no reference resolver for <language>`, never `valid`.
4. Verdict: `valid` (no issues, all checks computed), `issues` (issues present), `unverified` (some checks abstained, none failed), `not_computed` (no check computed, e.g. unsupported language).
5. Limits preserved: snippet ≤ 256 KiB, batch ≤ 32 items / 512 KiB; reference issues and suggestions are capped with an explicit `truncated` flag.

**Checks in `file` mode** (`snippet-as-file`, implies `path` + workspace `id`):

1. Everything in `snippet` mode, against the target file's directory/package context (unresolved references are `error`).
2. **Symbol diff**: outline of the snippet vs outline of the current file at the workspace revision — added, removed, changed symbols; for changed functions/classes compare **parsed parameter/return tokens** from the signature line, because `Symbol.signature` is truncated at 200 bytes (`src/symbols.rs:27`) — signatures that differ beyond the truncation point are compared by parameter-token extraction, and a signature unavailable for comparison is reported `unverified`, not `unchanged`. Body-change is a flag, not an issue.
3. **Breaking call sites**: from the workspace code graph (`src/intelligence/graph.rs`), reverse edges of kind `Calls`/`Imports` to removed or signature-changed symbols, matched **through imports** (caller imports the target module/file) rather than by global name; test files are included as call sites; each edge carries the graph's `Confidence` (`resolved` vs candidate). Dynamic access that the graph cannot resolve (e.g. `getattr`, attribute dispatch) makes the check `unverified` with a reason instead of silently reporting no callers. Each site is an issue `{rule: "breaking_call_site", path, line, symbol, reason: removed | signature_changed, confidence}`.
4. The response is read-only (no apply, no revision bump); the same `EditOp` the caller would apply is a normal `POST /api/workspaces/apply` with `expected_revision`.

**Execution boundary (owner answer 2026-12-24).** "Static snippet check with optional test run of the file with the updated snippet (which might require an updated/extended test file)" — the run is **not** a snippet-route flag. The caller submits a `JobKind::Evaluate` job (`POST /api/jobs`) with `evaluate.changes` containing the replacement file **and** the test-file edit, `evaluate.kind: "test"` (or `lint`/`build`), and `evaluate.expected_revision`. The worker applies the batch to an ephemeral copy and returns the verdict (`src/domain.rs:630-650`; `src/testing` for test discovery/history). No untrusted code runs in `coding serve` or inside validation routes.

**Surfaces.** Add `path` and `mode` to `validation.snippet` and the `snippets` item schema in `src/action_catalog/analyze.rs` (the catalog auto-generates MCP/CLI tools). Web console: a snippet-check form in the project insights (workspace picker + path + code → verdict and issues), submitted through a SvelteKit server action (§3.4).

### 3.2 Clean-code analysis families

Extend the closed `AnalyzeFamily` enum (`src/domain.rs:707`) with four variants — `Design`, `Documentation`, `DataArchitecture`, `Tests` — and their dispatch/applicability in `src/runner/analysis.rs` (same per-ecosystem applicability table, same `analysis[]` item shape, no LLM, deterministic). Each family emits:

- `family`, `contract` (`coding.design/1`, `coding.documentation/1`, `coding.data_architecture/1`, `coding.tests/1`), engine/rule-set version;
- `findings[]` with the existing finding shape (`rule`, `severity`, `message`, `path`, `start_line`/`end_line`, `evidence`, optional `heuristic: true`);
- `metrics` (family-specific counters/ratios, e.g. `documented_symbols/total_symbols`, `skipped_tests`, `coverage_lines_bp`);
- `coverage { complete, partition }` in the duplication style: every eligible in-scope file is accounted for, and an incomplete scan is reported as degraded, never clean;
- `checks[]` with per-check tri-state (`computed | unverified | not_computed` + reason) for checks that need inputs the request may omit;
- `gate: Option<GateVerdict>` where a threshold applies (`pass|fail|indeterminate`, advisory vs enforced exactly as the duplication gate).

**Shared `AnalyzeSpec` extension.** Adding to `AnalyzeSpec` (`src/domain.rs:1027`, closed with `deny_unknown_fields`, validated in `validate_analyze_options` `:3595`):

- `changed: Option<ChangedSpec>` — a diff basis for checks that need one: `base_revision` (workspace revision or git ref) and/or explicit `changed_lines: [{path, start_line, end_line}]` (bounded, ≤ 500 files). Checks needing `changed` report `not_computed` (`reason: "changed_lines not supplied"`) when it is absent — they never report clean.
- Family option blocks `design`, `documentation`, `data_architecture`, `tests` — closed structs with bounded values, following the duplication-options pattern (`validate_analyze_options` `:3595`). An option block is valid only when its family is selected (same rule as `duplication` at `:3649`).

**`design`** — repo-wide design and typing rules over the existing tree-sitter outline/symbols, recomputed in the Pod (no LLM):

- function length (long function), parameter count, nesting depth, boolean-flag parameters;
- wildcard imports (`from x import *`), circular imports (graph cycles as findings);
- typing hygiene: missing parameter/return annotations (Python), `Any`/`any`/`unknown`/`interface{}`, suppression inventory (`# type: ignore`, `@ts-ignore`, `as any`, `#[allow]`) — a count per file/rule, plus "new suppressions" only when `changed` is supplied;
- graph facts folded into the same finding shape: cycles, dead code, architecture-rule violations from `.coding/architecture.json`, coupling/fan-out bounds. The family **recomputes** the graph and rules from the tree via library modules `crate::intelligence::{graph, rules}` (they are crate modules, not service-only), bounded by the graph builders' node/edge caps; when the graph is truncated the family reports `complete: false`;
- deterministic fix hints (rule id → suggested action), never generated patches.

**`documentation`** — comments and documentation:

- doc coverage on public symbols: documented / total + percent, per file and repo (Python `DocumentationValidator` parity);
- missing docs on public symbols; TODO/FIXME inventory (rule + location; age is the caller's comparison against an earlier run, not stored); commented-out code blocks;
- **stale references in comments/docs** — bounded heuristic extraction of code spans, workspace-relative paths (`path`, `path:line`) and symbol-shaped tokens in markdown/code comments, checked against the workspace file/symbol outline via the claim-reference validators; every such finding carries `heuristic: true`; unmatched tokens are `warning`;
- broken relative links in markdown docs (exact, not heuristic);
- docs-sync for a changed public API — only when `changed` is supplied; otherwise that check is `not_computed` (the existing PR-validation documentation check is lifted to repo scope).

**`tests`** — clean tests and sufficient coverage. **Input contract (new):** the runner Pod has only the source tree, so coverage and history must come in through `AnalyzeSpec.tests` (`TestsOptions`, closed):

- `coverage: Option<CoverageInput>` — bounded coverage report text (≤ 32 MiB, the existing `MAX_COVERAGE_JSON_BYTES`/report cap) in any of the eight supported formats, or `coverage_lines`/`coverage_pct` when the caller already summarised it. `coverage_job_id` resolution would need service-side lookup at submit time and is out of scope for v1. Absent → gate `indeterminate`, patch coverage `not_computed`.
- `thresholds: {lines_bp, functions_bp, branches_bp}` and `enforced: bool` (advisory by default);
- `flaky_tests: Vec<String>` — optional caller-supplied flaky test names (from the service's `testing/history` flaky route, which the caller can query first); absent → flaky check `not_computed`;
- uses the shared `changed` option for patch coverage and `untested_change`.

Rules:

- coverage threshold/gate per repo (lines/functions/branches) over the supplied report; `pass | fail | indeterminate`; fails the check only when `enforced: true`;
- **patch coverage** on changed lines: extend the coverage parsers in `src/runner/coverage.rs` to retain a **bounded** per-file line-hit map (covered and missing lines, capped; explicit `truncated` flag; totals unchanged). Per-format capability: lcov `DA:` yes; coverage.py JSON (`pytest_json`) `executed_lines`/`missing_lines` yes; llvm-cov JSON derived from `segments`; Go coverprofile ranges expanded to lines; Istanbul `coverage-summary.json` is totals-only (line hits need `coverage-final.json`/lcov); JaCoCo, Cobertura, gcovr line elements yes. A format/input without line data, a clipped file (`MAX_COVERAGE_FILES = 500`) or a truncated map makes patch coverage `indeterminate` with a reason;
- coverage delta vs a base report (caller supplies the base report or both summaries), computed at read time, never stored;
- test-quality rules: skipped/ignored/xfail tests, assertion-free tests, source changed with no mapped test (graph `Verifies` edges, requires `changed`), flaky tests from the supplied `flaky_tests` list.

**`data_architecture`** — clean data architecture and design, over the existing parsers (`analysis/data-models` job, `parity_schema`, data entities/columns):

- static schema/migration rules: missing PK, FK without index, naming conventions, nullability, orphan tables (table declared in migrations but referenced by no parsed model), migration ordering/gaps. Rules whose input does not exist for the repo's ecosystem (e.g. no parseable model source) are `not_computed` with a reason;
- **destructive-migration detection**: DROP/ALTER that removes columns/tables/constraints without an explicit allow marker (`-- coding: allow-destructive` on the statement);
- **migration immutability**: there is no applied state in a repository (sqlx `_sqlx_migrations` is runtime). The check compares migration-file checksums against either a caller-supplied `applied: [{path, checksum}]` manifest or the tree at `changed.base_revision`; a migration present at the base but changed now is a `migration_changed_after_base` finding. Without a manifest or base revision the check is `not_computed`;
- **schema-vs-migration drift**: in the Pod, materialise the migration set against the throwaway PostgreSQL 19 (`src/runner/postgres.rs`, which today only starts the cluster and exports `TEST_DATABASE_URL`; replay/query code is new) and diff the resulting schema against the declared models. Only for toolchains with an executable migration path (plain SQL files or an installed migration tool) — otherwise `not_computed`; Pod or database failure is `not_computed`, never clean.

**Consolidated clean-code report shape** (`coding.clean_code/1`): a shaping function over a completed analyze job's `analysis[]` — per aspect (`duplication`, `design`, `documentation`, `data_architecture`, `tests`) finding counts by severity, the aspect's headline metrics, gate verdicts, per-check status, and the finding list with `file:line`. No new persistence, no statuses, no lifecycle: it is derived in the response/web view from the job result (bounded inline; full lists by artifact like duplication's `report: "artifact"`). The summary is complete only for aspects present in the run's `families`; an aspect run with `report: "artifact"` contributes its bounded inline counts and an artifact pointer.

### 3.3 Data architecture

- **No new tables, no new store.** The workspace tables (`workspace_files`, `workspace_revisions`), job rows and result artifacts carry everything; findings stay in the job result (bounded inline + artifact). Comparisons (before/after, delta) are computed from two job results or two revisions at read time; nothing is stored as a "finding lifecycle".
- **Contract extension.** `AnalyzeSpec.families` gains the four variants (closed enum validation rejects unknown names); family option blocks are closed (`deny_unknown_fields`) with bounded values; `changed` and the family options are validated by `validate_analyze_options` (`src/domain.rs:3595`).
- **Shared finding shape and honesty.** All families return the same finding record and the same tri-state/gate vocabulary as duplication; every result is stamped with the engine/rule-set version and contract id so a re-run with a different engine is detectable.
- **Bounded coverage completeness.** Each family returns a coverage partition (`files_walked = eligible + outside_scope`, `eligible = analyzed + skipped reasons`), and `complete` is true only when all partitions balance; a partial scan is never reported as a clean codebase.
- **Bounded line-hit maps.** Per-file covered/missing line sets are capped (bytes/entries) with an explicit truncation flag; totals are unaffected; a clipped or truncated map degrades only the checks that need it.
- **Inputs come from the request, never the service DB.** The runner Pod has the tree and the job input only. Coverage text, changed lines, base revision, applied-migration manifest and flaky-test names travel in `AnalyzeSpec`; without them the corresponding check is `not_computed` with a reason.
- **No snippet execution.** `coding serve` and the runner's validation routes never execute submitted snippet text; execution only happens through the existing `evaluate`/`test` job path in a Pod.

### 3.4 Web console

- Project insights: add a clean-code section rendering the consolidated summary and each new family (findings list, metrics, gate, coverage completeness, per-check status) from the existing job-result parsers (`web/src/lib/jobs/`).
- Add a snippet-check view (workspace selector, path, code, optional `mode: file` → verdict and issues, with a copyable `evaluate` request for the test-run path). The form calls `/api/validation/snippet` through a SvelteKit server form action/loader using the existing server-side API client pattern (`web/src/lib/insights/loader.server.ts`); the licence token is never embedded in the client bundle.
- Parse/normalize in `web/src/lib/` and add unit tests alongside existing jobs-results tests; no fixture data in production screens.

### 3.5 Non-goals

- No workflow or state objects: no findings lifecycle/triage, no lanes, no claims, no agent sessions, no approvals, no baselines registry.
- No session identity, no change to tenant-scoped MCP pointers other than documenting the caveat.
- No LLM in `coding`; no generated patches (deterministic fix hints only).
- No snippet execution inside validation routes.
- No service-side enrichment of analyze inputs in v1 (no `coverage_job_id`/history lookup at submit time; callers pass the data in the request).
- Cross-language pattern similarity (Python's `cross-language-patterns`) is noted as a later option, not in this pack.

## 4. Reuse map

| Path | Role | Change |
|---|---|---|
| `src/routes/validation.rs` | snippet/snippets routes, reference route, analysis routes | add `path`/`mode` to `SnippetRequest` and `SnippetItemRequest`; route snippet-mode checks; new contract version |
| `src/intelligence/snippet_binding.rs` | `analyze_python_imports`, `resolved_relative_module` | pass the file path at the call site; no API change expected |
| `src/intelligence/validation.rs` | `validate_snippet*`; `check_references` | reuse syntax verdict conventions; the reference check for snippets is **new** scope-aware code (not `check_references`) |
| `src/intelligence/claim_references.rs` | tri-state file/function/class reference validators | reuse verdict/suggestion conventions; stale-reference checking of docs comments |
| `src/symbols.rs` | workspace symbol outline; `Symbol.signature` truncated at 200 bytes | outline of snippet + current file for symbol diff; parameter-token comparison |
| `src/intelligence/graph.rs` | graph nodes/edges, `EdgeKind::{Calls, Imports, Verifies}`, `Confidence` | reverse call-edge lookup for breaking call sites; `Verifies` for test mapping; recomputed in Pod by `design`/`tests` |
| `src/routes/workspaces.rs:2151,1907` / graph code | workspace graph, symbols, call graph | graph/symbol source for snippet file mode |
| `src/domain.rs` | `AnalyzeFamily`, `AnalyzeSpec`, `JobKind::Evaluate`, `EvaluateSpec` | add four family variants, `changed`, family option blocks |
| `src/runner/analysis.rs` | family applicability + dispatch + result assembly | dispatch the four new families |
| `src/runner/coverage.rs`, `src/testing/parsers.rs` | coverage parsers | bounded per-file line-hit maps; per-format capability table |
| `src/testing/history.rs` | test history / flaky (service-side) | **not called from the runner**; its flaky list is caller-supplied in `TestsOptions.flaky_tests` |
| `src/runner/postgres.rs` | throwaway PostgreSQL 19 (starts cluster only) | new replay/query code for `data_architecture` drift |
| `src/intelligence/rules.rs` | `.coding/architecture.json` | fold architecture-rule violations into `design` findings |
| `src/action_catalog/analyze.rs` | `validation.snippet(s)` and analyze actions | add snippet fields; catalog entries for new families and options |
| `web/src/lib/insights/*`, `web/src/lib/jobs/*` | console panels and result parsers | clean-code section, snippet-check view via server action |

## 5. Verification

- Baseline citations in this document resolve at `main@cd1941f` (`git show main:<path>`); line numbers re-checked at write time.
- The unit contracts in [stories/](stories/) pass conveyor's offline issue-contract check (`python3 scripts/ci/board.py --contract-body <file>` in the conveyor checkout) with zero gaps.
- Every `@verify` id in [features/](features/) matches exactly one scenario, one story `Verify:` line and one DoD row.
- Diagrams render with `mmdc` (light and dark themes) — see [diagrams](../../design/architecture/diagrams/).

## 6. Development tool surface — context and operating model (Part II)

**Owner direction (2026-12-24/25).** The entire further development of `nonagenticai/conveyor`
and `netcare/planningstool-videoafspraken` — and of any GitHub repository, including future
conveyor tenants' own private repositories — must be done by Claude Code sessions and by conveyor
using the **coding app alone**: no bash, no git or `gh` CLI, no other tools. Coding's job is to
**replace the bash + git + gh + local toolchain** a Claude Code session uses today. Coding does
**not** replace or augment GitHub, and holds no workflow state.

Callers are interchangeable and carry no identity in coding:

- **Conveyor** is full workforce management using coding as a set of tools; conveyor-managed
  sessions do conveyor repo work.
- **Owner-managed Claude Code sessions** use coding as a set of tools as well.
- **GitHub** remains the only workflow: issues, pull requests, reviews, labels, assignees,
  rulesets, auto-merge/merge queue and closure. Human decisions are taken there.
- A future separate **IT-operations application** (part of conveyor) will own cluster management
  (k8s/Flux) work; coding has no deploy or cluster surface.

**Fixed constraints.**

1. **No workflow objects, no session identity, no LLM.** The Part I operating model (§1) is
   unchanged: a tenant-scoped workspace is the unit; operations are sequential and idempotent;
   coding stores no lanes, claims, sessions, approvals, questions or review state, and makes no
   model calls. Coding provides information and execution only.
2. **Execution:** a workspace-bound persistent **repo dev container** per workspace, driven from
   a repo-declared toolchain definition, with a caller-supplied definition when the repository
   has none (prior art: the archived Python `coding-containers` `python`/`python+rust` toolchain
   profiles and workspace hints). Structured jobs stay for deterministic analysis and evidence.
3. **Gates:** GitHub CI is the verdict. Coding runs fast/affected gates for feedback inside the
   dev container and dispatches/reads CI checks, logs and reruns with a bounded wait. A fast-gate
   run is never reported as "CI green".
4. **Human gates:** GitHub is the surface (issue/PR create/update/comment/review/approval/
   closure). A session either finishes with a structured handoff or performs one bounded wait;
   coding adds no inbox or approval object.
5. **Sandbox:** non-root, **no credentials in the Pod** (no GitHub token, no cloud or registry
   credentials beyond image pull), git + rootless Docker/buildkit and package-manager egress;
   all GitHub reads and writes go through coding routes. No `gh` shim.
6. **Tenancy:** one multi-tenant coding deployment; each tenant configures its own GitHub App
   installation and its own source/output/admin allowlists.
7. **Out of coding:** hooks, agents, skills and guardrails that adapt Claude Code to the final
   coding app (claim before branch, one PR per unit, DoR, DCO, protected paths) are delivered in
   a later `claude-fleet` PR once coding is implemented. Policy is not enforced in coding.

## 7. Part II — verified baseline (`main@cd1941f`)

| Capability | State today | Evidence |
|---|---|---|
| Workspace create/read/edit | Create from empty/upload/git (`from`), tree/read/search/apply/diff/revisions/revisions/symbols; protected `read_only` roots; `expected_revision` per write | `POST /api/workspaces` `src/routes/workspaces.rs:260`; `WorkspaceFrom` `:217`; `POST /api/workspaces/apply` etc. |
| Workspace git | `status`, `diff`, `commit`, `restore`, `branch`, `push`, `fetch` only; no merge/rebase/conflict resolution, no working tree history | `src/routes/git.rs:68,98,130,161,192,227,270`; requests `src/git/state.rs:111,130,155`; `src/git/remote.rs:183,398` |
| Job execution | Closed `JobKind`; `check`/`test`/`lint`/`build` plans per profile (`rust`, `python`, `js`, `go`, `c`, `java`, `csharp`); one pinned runner image and capability flags; `command` kind runs allowlisted argv only — no shell, no Docker, no browsers | `src/domain.rs:16,674`; `src/runner/mod.rs:1332`; `src/sandbox.rs:34,38-114`; `src/runner/command.rs:49,313-323` |
| Interactive sessions | `open`/`status`/`close`/`exec`/`services/*`/`sync`/`reap`; TTL 30 s–1 h; exec timeout ≤ 300 s; output caps 32 KiB/16 KiB; ≤ 8 services; loopback services; allowlisted argv; ephemeral Pod pinned to a workspace snapshot | `src/routes/sessions.rs:386-652`; `src/sessions/runtime.rs:343,660,749,797,1146`; `src/sessions/model.rs:12-35` |
| GitHub gateway | `POST /api/github` with 48 closed ops: issues/labels/assignees/milestones, branches incl. `branches_claim`, commits/compare/file changes, PR create/get/files/list/commits/update/review/comment/checks/merge/mark_ready, Actions runs/logs/rerun/cancel, workflows list/dispatch/enable/disable, repos/tree/contents/search/checks | `src/routes/github.rs:30,46`; `src/github_gateway.rs:115,263,546` |
| GitHub auth + allowlists | Deployment-level GitHub App (primary/public) or a user token; allowlists `CODING_SOURCE_REPOS`, `CODING_OUTPUT_REPOS`, `CODING_GITHUB_ADMIN_REPOS`; no per-tenant App configuration | `src/github_app.rs:31-54,208,233,485,503`; `src/allowlist.rs:57-70` |
| CI bridge | `ci_wait` job polls checks/runs; workflows dispatch and Actions run reads exist; no repo-declared fast-gate recipes and no gate-result shape | `src/ci_wait.rs`; `src/github_gateway.rs:213-235` |
| Dev environment | No repo- or caller-defined environment; runner image fixed by `CODING_RUNNER_IMAGE`; prior art (archived Python service) had `python`/`python+rust` toolchain profiles with image map, resources and workspace services | historical `nonagenticai/coding-containers` `src/core/toolchain.py`; `src/sandbox.rs:33-114` |

**Missing for the two repositories today.** Arbitrary repo commands and scripts (`bash
scripts/ci/gate-affected.sh`, `scripts/ci/push-check.sh`, `board.py`, `uv`/`pytest`/`ruff`/`mypy`/
`bandit`/`jscpd`/`alembic`, Playwright across three browsers, `docker build`/compose, `trivy`,
`hadolint`, `reuse`, `schemathesis`, `mutmut`, `ZAP`); long test loops and services; git history
and merge/rebase/conflict handling; GitHub review threads, auto-merge/merge queue, update-branch
and closure; per-tenant private repositories.

## 8. Part II — target design

### 8.1 Dev-environment definition and resolution (U9)

A **dev-environment spec** (`coding.dev_env_spec/1`) is a closed, bounded document describing how
to run a repository's own toolchain. Sources are resolved in this order and the source is
recorded:

1. **Repository manifest** — `.coding/dev-env.json` in the workspace tree at the workspace base
   revision. Closed with `deny_unknown_fields`, at most 32 KiB:
   - `image`: allowlisted image reference (`name@sha256:…` required at resolution; a tag is
     resolved to its digest once and pinned);
   - `build`: optional `{containerfile: <relative path>, context: <relative subdirectory>,
     args: [{name, value}]}` — built by a builder job, content-addressed by hash, cached in the
     tenant-scoped registry;
   - `toolchains`: list of names declared for `doctor`/display (the image is the source of truth);
   - `setup`: at most 20 commands `{argv, cwd?, timeout?}` run once at first container start
     (no secrets, egress allowed);
   - `services`: at most 8 `{name, argv, port?, ready_path?, env_names?, max_lifetime?}` loopback
     services, plus the built-in `postgres` (PostgreSQL 19 throwaway) and `redis`;
   - `env`: at most 32 `{name, value}` non-secret values (validated names, ≤ 4 KiB each; names
     matching secret patterns are refused);
   - `resources`: `{cpu, memory_mi, disk_gi}` within deployment bounds;
   - `workdir`: relative path; `ports`: ≤ 8 (1024–65535, never 8000).
2. **Caller-supplied definition** — a conveyor or Claude session may pass the same spec object
   when the repository has no manifest, or may pass `override: true` with a reason when the
   repository manifest is incomplete. The resolved spec records `provenance: "repository" |
   "caller" | "detected"` and, for a caller override, the reason. Bounds and allowlists are
   identical.
3. **Ecosystem detection fallback** — when neither is present, coding detects the stack from root
   markers (`Cargo.toml`, `pyproject.toml`/`uv.lock`, `package.json`/lockfile, `go.mod`,
   `CMakeLists.txt`/`Makefile`, `pom.xml`/`build.gradle`, `*.csproj`) and resolves the matching
   built-in profile image with the Part I runner's toolchains. A repository that matches nothing
   is a typed 400 `dev_env_not_defined`, never a guessed environment.

Validation failures (malformed manifest, over-cap values, image not allowlisted, port or path
outside bounds, secret-shaped env) are typed 400s before a container or builder exists. The
resolved spec is stored on the dev-env record (§10) and echoed in the open response.

Prior art: archived `nonagenticai/coding-containers` ran fixed `python`/`python+rust` toolchains
with resource profiles and workspace services; the concept is reused, not the code. The new
manifest makes the same definition repository-owned and caller-overridable.

### 8.2 Workspace-bound persistent dev container (U10)

**Resource.** A dev environment is bound to one workspace (`POST /api/dev-envs/open`, `/status`,
`/close`, `/reopen`; static-POST twins and MCP/catalog actions generated from the catalog). One
active container per workspace; `expected_revision`/idempotency follow the workspace rules. The
container survives across calls while the workspace exists; it is torn down by `close`, by
workspace delete/restore semantics, and by the reaper after **24 h idle / 7 days maximum** (the
workspace retention bound). An expired container is reconstructed from the workspace tree, git
checkout and resolved spec on the next `open`; in-memory state and services are lost and that
loss is reported.

**Git checkout.** The container holds a real git repository for the workspace:

- the workspace base repository is first imported into a **bounded bare mirror** on the coding
  service (fetched with the tenant App token, never a Pod credential); the mirror also carries
  the target branch head fetched by coding;
- the container checkout is materialised with a local branch, the workspace base commit as
  `HEAD` and the mirror as the remote; `git status`, `git diff`, `git log`, `git merge-base`
  and `git show origin/<base>` work offline (repo gate scripts such as `gate-affected.sh` rely
  on them);
- a container `git fetch`/push never talks to GitHub with a credential: fetch goes through a
  coding git route (mirror update), and commit/push of results go through the workspace git
  routes or `github_op` delivery, which use the tenant App token server-side.

**Sync.** Edits made by commands or the shell exist in the container checkout until synced.
`POST /api/dev-envs/sync` returns changed/added/deleted files as the existing bounded transport
(gzip+base64, the `evaluate`/`format` shape) and can apply them as a workspace revision with
`expected_revision`; if the workspace moved, the sync is refused 409 `revision_conflict` and no
write happens (the caller re-reads and retries). Files under `read_only` roots are never
returned or applied; the workspace caps (32 MiB compressed, 128 MiB uncompressed, 8 MiB file,
100 000 entries) apply to sync. A sync reports truncation or skipped entries instead of silently
dropping them.

**Sandbox and tenancy.** The container is a Pod in `CODING_RUNS_NAMESPACE` under the same
Restricted-PSS/kata isolation as jobs:

- non-root user, read-only root, one bounded writable work volume and `/tmp`; no host mounts, no
  privileged mode, no access to the Kubernetes API or service account token;
- **no credentials**: no GitHub token, App key, registry pull credential beyond the image pull,
  cloud credential or tenant secret is placed in the Pod; `env` values from the spec are
  non-secret; outbound GitHub calls from inside the container are unauthenticated (public
  metadata only) and all repository/GitHub work goes through coding routes;
- rootless Docker/buildkit is available for repository image builds and compose tests; package
  managers reach the public internet through the deployment's egress/mirror path; cluster
  services and other tenants' Pods remain unreachable by NetworkPolicy;
- one container per tenant workspace; pod name, namespace and tenant are recorded; a Pod that
  cannot start is a retryable infrastructure error (`Stuck`), never a verdict about the code;
- resource requests/limits follow the resolved spec within deployment ceilings (CPU, memory,
  disk); exceeding a ceiling is a typed 422 at open, never an OOM-killed container later.

### 8.3 Commands, services and logs in the dev container (U11)

- **Exec.** `POST /api/dev-envs/exec` runs either a shell command (`/bin/bash -lc <command>`,
  the replacement for the developer's terminal) or an argv list directly, with `cwd` inside the
  workspace, declared non-secret env additions, and a timeout (bounded, default 120 s, max
  86 400 s capped by the job/container deadline). The result (`coding.dev_exec/1`) carries exit
  code, signal, duration, bounded stdout/stderr (32 KiB / 16 KiB) with `truncated` flags,
  `timed_out`, and cancellation state. Cancellation kills the process group, not the container.
  Output is not interpreted as instructions by coding and never contains credentials it did not
  receive.
- **Background commands and services.** A command may be started in the background
  (`POST /api/dev-envs/commands`), listed (`/commands`), log-tailed (`/commands/{id}/log`,
  bounded tail), stopped (`/commands/{id}/stop`) and probed. Services in the resolved spec start
  with the container or on request (`POST /api/dev-envs/services`), are loopback-only (the
  existing sessions service rules: port 1024–65535, never 8000, readiness probe, ≤ 8 services,
  bounded lifetime, process-group stop), and the built-in `postgres` (PostgreSQL 19 throwaway)
  and `redis` export `DATABASE_URL`/`TEST_DATABASE_URL` and `REDIS_URL`/`TEST_REDIS_URL` to the
  child only, matching the existing `command` kind.
- **Docker.** Rootless Docker/buildkit inside the container supports `docker build`, `docker
  compose` and image inspection for local tests; images are not pushed (no registry credential).
  A build's layers stay in the container's writable volume and count against the disk bound.
- **Structured jobs remain.** `test`, `check`, `lint`, `build`, `evaluate`, `analyze`, `scan`,
  `sbom`, `image_scan`, `contract`, `parity_*` keep their deterministic plans and result shapes
  on the same workspace; the dev container is the arbitrary-toolchain complement, not a
  replacement. A gate run in the dev container is advisory and carries the `fast` marker of U13.

### 8.4 GitHub issue/PR lifecycle completion (U12)

Extend the closed gateway (`GithubOp`) with the operations a session needs to run the full
issue/PR conversation without `gh`. Every op takes the same `{op, repo, …}` request, is
classified read/write/admin against the tenant allowlists (U14), validates logins, numbers,
labels and bodies, is bounded and returns typed errors. Existing 48 ops are unchanged.

| Area | New ops |
|---|---|
| Reviews and threads | list reviews; list review comments; list review threads with resolved state; reply to a review comment/thread; resolve and unresolve a review thread |
| PR metadata | request reviewers / re-request review; add/remove PR assignees; add/remove PR labels (typed on PR numbers); convert to draft / mark ready (`pulls_mark_ready` exists) |
| Merge controls | enable/disable auto-merge (with method `merge`/`squash`/`rebase`); merge-queue enqueue/dequeue; read merge state/mergeability; update branch (merge base into head or rebase) |
| Closure | close/reopen a pull request; reopen an issue (close exists) |
| CI details | check-run annotations list (check-run or commit); Actions run jobs and step details; workflow artifacts list and bounded download |
| Releases and rules | list/create tags and releases (bounded body); read repository rulesets and branch protection (required checks, required approvals, allowed merge methods, auto-merge enabled) — read-only |
| Checks and facts | keep `pulls_checks`/`commits_checks` three-valued verdict; extend with check run ids/names for annotations |

Semantics: coding does not decide merges, approvals or labels; it only exposes GitHub's own
operations. A merge write remains on the admin allowlist as today; a session following repo rules
(such as "never merge", "never set `po:approved`") is constrained by the human workflow and the
later claude-fleet hooks, not by coding inventing policy. All writes carry an audit outcome
(op, repo, number, actor tenant, result), never payload secrets.

The dev container has no `gh` and no token; GitHub facts come from these gateway ops or
`repo_tree`/`repo_file`/`workspace` reads.

### 8.5 CI bridge and fast-gate recipes (U13)

- **Fast-gate recipes** live next to the dev-env definition: repository manifest
  `gates.fast[]` (or caller-supplied spec), each `{name, argv, cwd?, timeout?}` (at most 16
  entries). `POST /api/dev-envs/gates` (or an action) runs one or all recipes in the dev
  container and returns `coding.gate_run/1`: `{name, argv, exit_code, signal, duration_ms,
  output_tail, truncated, fast: true}` with a check status `pass | fail | error`. These are
  feedback, never the CI verdict.
- **CI operations** use the existing gateway: workflow dispatch (`workflows_dispatch`), run/job
  reads (`actions_runs_get`), log archive (`actions_runs_logs`), rerun/cancel, and
  `commits_checks`/`pulls_checks` for the three-valued verdict; `job.ci_wait` performs the one
  bounded wait (`timeout_seconds`, terminal states only; a missing check is never `passed`).
- **Failure summary** is a deterministic shaping function over a run's jobs/steps and logs:
  failing check names, first failing step and a bounded log excerpt (≤ 16 KiB) — no log text is
  executed or followed as instructions. It answers "what is the first real error at this SHA".
- **Evidence** links `{repo, head_sha, branch, pr_number?, run_id?, check_verdict, waited_ms}` and
  is returned inline (no workflow state stored). `ci_wait` remains a bounded job; callers
  enqueue and leave rather than polling in a loop.
- Repository scripts that shell out to `gh` cannot run in the dev container (no `gh`, no
  credentials). Their facts are available through gateway ops (`actions_runs_*`, `pulls_checks`,
  `issues_*`, `pulls_*`); such scripts remain CI-only. This is an accepted limitation (§9).

### 8.6 Workspace git parity (U15)

Add the git operations a lane needs, on the workspace's own git state and the same allowlists:

- **merge** a base branch/commit into the workspace branch (fast-forward or merge commit with
  author/committer and a typed message); **rebase** onto a fetched base (or use GitHub's
  update-branch op when the branch is pushed);
- **conflict report** when a merge/rebase stops: conflicting paths with the conflicting hunks
  (bounded), the tree materialised with conflict markers so the session can resolve via normal
  edit ops, and `continue`/`abort` operations; a conflict is never auto-resolved;
- **commit** takes optional `author`, `committer` and explicit `trailers` (including
  `Signed-off-by:`), preserving existing message/sign-off support; a commit records its parents
  and is visible in `git log` inside the dev container after sync;
- **fetch** records a remote base for `main`/PR heads; **push** refuses non-fast-forward and
  protected/default branches with typed codes naming the recovery (fetch + merge/rebase, then
  push); branch delete is available (`branches_delete` exists for remote, workspace branch
  delete added); tags are created through the GitHub release/tag ops (U12);
- **reset/restore** remain the existing revision restore; the dev container checkout is
  refreshed from the new revision on the next sync.

The workspace base mirror (§8.2) means all of this works without a network credential in the
container.

### 8.7 Per-tenant GitHub App and private repository access (U14)

One multi-tenant coding deployment; tenant is the trusted `X-Tenant-Id` header (existing
`src/tenant.rs`).

- **Tenant GitHub App configuration** (tenant-scoped row, private key by secret reference or
  sealed envelope, never plaintext in responses): `{tenant_id, app_id, installation_id,
  private_key_ref, state}`; optional user-scoped token remains a per-tenant option for a tenant
  that cannot install an App. The App installation determines which repositories a tenant can
  reach; no deployment-wide fallback.
- **Tenant allowlists**: `source_repos`, `output_repos`, `admin_repos`, `create_orgs` are
  tenant-scoped rows (the current env vars become the legacy `default` tenant's rows for
  compatibility). A repository outside the tenant's allowlist is refused before any GitHub call
  with the existing typed codes; an owner installation that is absent/revoked is
  `github_app_not_installed` (403), never another App.
- **Token handling**: installation tokens are minted per tenant+installation, cached with expiry,
  and exist only in the coding service; they are never returned to callers or placed in a Pod.
  Workspace git, mirror fetch (§8.2), gateway ops, delivery and dev container mirror refresh all
  use this service-side token for the tenant's repo.
- **Private repositories**: import/fetch/tree/file/compare/diff/PR flows work for any repo the
  tenant App is installed on and the tenant allowlists permit; public repos remain reachable with
  no App.
- **Isolation**: every workspace, dev-env, job, dev container, mirror and lease query is
  tenant-scoped (foreign ids are 404); NetworkPolicy keeps dev containers from reaching other
  tenants' Pods or cluster services; image caches/pulls are digest-pinned and tenant-scoped;
  access outcomes are audited (`github_op`, repo, tenant, result, no payload secrets).
- **Failure honesty**: a missing installation, a disabled tenant App, an unallowlisted repo or a
  malformed config fails closed with a typed error; no silent fallback to a deployment App or
  another tenant's credentials.

## 9. Part II — data architecture and state

New stores only for this part; no workflow tables:

- **`workspace_dev_envs`** — tenant, workspace id, resolved spec JSON (bounded, the resolved
  document), provenance (`repository | caller | detected`), manifest path/hash, image digest,
  resource profile, state (`stopped | starting | running | failed | reaped`), pod name/namespace,
  timestamps (created, last_used, expires_at), last error. One active row per workspace; history
  is the workspace revision/reason trail and job log, not a lifecycle.
- **`tenant_github_apps`** (and tenant allowlist rows) — tenant-scoped configuration and
  allowlists as in §8.7; private key/secret referenced or sealed, never logged; installation
  token cache is in-process with expiry, never a table column in plaintext.
- **No** lanes, claims, sessions, approvals, questions, review state, findings lifecycle or
  baselines. Container command logs, gate results and CI evidence are bounded job/dev-env
  outputs (rows/artifacts) like existing job results.
- **No LLM tables or calls.**

## 10. Part II — reuse map

| Path | Role | Change |
|---|---|---|
| `src/sessions/*`, `src/routes/sessions.rs` | TTL-bounded interactive Pods, exec, services, sync, reap | evolve into (or add alongside) the workspace-bound dev container: persistent lifetime, repo image, shell exec, workspace sync, no credentials; existing session routes stay compatible |
| `src/sandbox.rs` | Pod spec builder and runner capability flags | dev-container Pod builder: non-root, no tokens, rootless Docker/buildkit, resources, NetworkPolicy; new capability flags for dev-env/dev container |
| `src/runner/command.rs` | Compiled-in argv allowlist, bounds | reused for built-in `postgres`/`redis` services and any structured fast command; the dev-container shell path bypasses the allowlist **only inside its isolated Pod** |
| `src/runner/mod.rs` | Per-profile job plans (`plan`) | unchanged for structured jobs; ecosystem detection fallback reuses profile markers |
| `src/domain.rs` | Closed job kinds and specs | new `DevEnvSpec`/`DevExecSpec`/`GateSpec` input structs (closed, bounded); no new workflow enums |
| `src/routes/git.rs`, `src/git/*` | Workspace git state, remote push/fetch | add merge/rebase/conflict/continue/abort, trailers, branch delete, typed non-FF refusals |
| `src/workspace_git.rs` | Repo tarball fetch, bare mirror source | bounded per-repo mirror + history materialisation for the dev container checkout |
| `src/github_gateway.rs`, `src/routes/github.rs` | Closed `GithubOp` gateway | add §8.4 ops with read/write/admin classification and bounded shapes; catalog/MCP generated tools follow |
| `src/github_app.rs`, `src/allowlist.rs` | App selection and allowlist envs | tenant-scoped App config and allowlists; service-side token use; legacy env path as default tenant |
| `src/ci_wait.rs` | Bounded CI wait job | reuse; add deterministic failure-summary shaping and evidence fields |
| `src/action_catalog/*` | Static catalog → MCP/CLI tools | catalog entries for dev-env, exec, services, gates, new gateway ops |
| `migrations/` | Embedded SQLx migrations | `workspace_dev_envs`, tenant GitHub App/allowlist tables; no workflow tables |
| `web/` | Console | optional dev-env panel (state, spec, logs, gate results); no token in client |

## 11. Part II — verification

- Baseline citations in §7 resolve at `main@cd1941f` (`git show main:<path>`); line numbers
  re-checked at write time.
- The unit contracts U9–U15 pass conveyor's offline issue-contract check
  (`python3 scripts/ci/board.py --contract-body <file>`) with zero gaps.
- Every `@verify` id `CC-U9-..`–`CC-U15-..` in [features/](features/) matches exactly one
  scenario, one story `Verify:` line and one DoD row; `@verify` ids are unique across U1–U15.
- New diagrams (`dev-surface-context`, `dev-env-sequence`, `github-lifecycle`) render with `mmdc`
  in light and dark themes — see [diagrams](../../design/architecture/diagrams/).
- Owner decisions D6–D13 appear in [ROADMAP.md](ROADMAP.md) §5 and the issue body.
