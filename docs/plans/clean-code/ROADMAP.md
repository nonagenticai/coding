# Clean-code analysis, snippet hallucination checks and the development tool surface — roadmap

- **Status:** design of record — planned work, nothing implemented. Validated against `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063` (2026-12-24).
- **Architecture and design:** [ARCHITECTURE.md](ARCHITECTURE.md) · **unit contracts:** [stories/](stories/) · **feature files:** [features/](features/) · **diagrams:** [docs/design/architecture/diagrams/](../../design/architecture/diagrams/).
- **Parts:** Part I — clean-code analysis families and snippet hallucination checks (U1–U8). Part II — the development tool surface that lets Claude Code sessions and conveyor do all work on any GitHub repository through coding alone, replacing bash, git and gh (U9–U15).
- **Trigger (Part I):** clean-code refactoring request on `netcare/planningstool-videoafspraken` (duplication already covered; design/typing, data architecture, documentation, tests/coverage missing) and the owner's clarification that "agent error detection" is static hallucination checking of snippets posted for files in the loaded workspace, with a test run going through the existing `evaluate`/`test` job path.
- **Trigger (Part II):** owner direction 2026-12-24/25 — the entire further development of `nonagenticai/conveyor` and `netcare/planningstool-videoafspraken`, and of any GitHub repo including future conveyor tenants' private repos, is done by Claude Code sessions and by conveyor using the coding app alone (no bash, no git/gh CLI, no other tools). Coding replaces the bash + git + gh + local toolchain; it does not replace or augment GitHub.
- **Operating model (fixed):** coding is not a workflow tool — a tenant-scoped shared workspace, deterministic analysis, results and workspace state served to any licence-token caller via REST/MCP/web/conveyor. No workflow objects, no session identity, no LLM, no cluster/deploy ops.

## 1. Objective

**Part I.** Close the remaining clean-code aspects as deterministic `analyze` families and make posted-for-a-file snippets statically checkable against the loaded repository, so a caller (Claude session, conveyor, CI, the console) can ask the coding app "is this clean code?" and "does this snippet belong in this file?" and get evidence-backed, tri-state answers — without storing workflow state.

**Part II.** Give a Claude Code session or conveyor the complete tool surface to work a GitHub repository end to end through coding alone: a workspace-bound dev container with the repository's own toolchain, full GitHub issue/PR lifecycle, CI dispatch/read as the verdict, git parity, and per-tenant GitHub access — while GitHub remains the workflow and coding stores no workflow state.

## 2. Clean-code aspect coverage

| Aspect | Today (at `main@cd1941f`) | Target after this roadmap |
|---|---|---|
| No duplication | `analyze` family `duplication` (exact/normalized/near, exhaustive `/6`, gate, artifact), `redundancy` kind | unchanged |
| Clean design & typed functions | complexity + hunts only | `design` family (U5) + snippet reference/symbol checks (U2, U3) |
| Clean data architecture | `analysis/data-models`, `parity_schema`, data entities | `data_architecture` family (U7) |
| Clean comments & docs | docs generator, consistency checks | `documentation` family (U4) |
| Clean tests & coverage | coverage parsers (metrics only, produced by a `test` job), testing history/flaky (service-side) | `tests` family: coverage gate, patch coverage, test quality, from caller-supplied coverage/changed/flaky inputs (U6) |
| Snippet hallucination detection | syntax + Python import binding (no path, no references); workspace `check_references` is a name-only regex scan | scope-aware snippet check + snippet-as-file diff (U1–U3) |
| Report & console | per-job results | consolidated `coding.clean_code/1` summary + console views (U8) |

## 2b. Development tool surface coverage (Part II)

| Capability | Today (at `main@cd1941f`) | Target after this roadmap |
|---|---|---|
| Dev environment | fixed runner image; no repo/caller toolchain definition | repo-declared, caller-supplied fallback, ecosystem detection (U9) |
| Repo commands | allowlisted argv only; no shell, Docker, browsers; ephemeral sessions ≤ 1 h | workspace-bound persistent dev container with shell, services, rootless Docker (U10, U11) |
| GitHub lifecycle | 48 gateway ops; missing review threads, reviewers, auto-merge/merge queue, update-branch, closure, annotations, artifacts, releases, ruleset reads | full issue/PR lifecycle through the gateway (U12) |
| CI | dispatch/read/log/rerun and bounded `ci_wait`; no fast-gate recipes | repo-declared fast gates in the dev container + CI as verdict and failure summary (U13) |
| Git | status/diff/commit/restore/branch/push/fetch; no merge/rebase/conflict | merge/rebase/conflict handling, trailers, typed non-FF refusals (U15) |
| Tenancy | deployment-wide allowlists and App selection | per-tenant GitHub App installation, tenant allowlists, fail-closed, audit (U14) |

## 3. Horizons and deliverables

Each unit has a full unit contract in [stories/](stories/) (user story, Gherkin `@verify`, INVEST Definition of Ready, per-scenario Definition of Done) and a feature file in [features/](features/). Units are ordered; later horizons depend on the earlier ones only where stated. Issue numbers are filed from this roadmap.

### H1 — Snippet truth (U1, U2, U3)

- **U1 — Context-aware snippet validation.** [stories/U1-snippet-context.md](stories/U1-snippet-context.md)
  - Deliverable: `path` (optional workspace-relative file path) and `mode` (`snippet`|`file`) on `/api/validation/snippet` and each `/snippets` item; language inferred from `path` when omitted; `path` passed to `snippet_binding::analyze_python_imports` so relative imports resolve; response contract version `coding.snippet_check/1` with additive `verdict`/`checks[]`/`issues[]`; `mode: "file"` without `path`/`id` is a typed 400; catalog/MCP `validation.snippet(s)` fields updated.
  - Acceptance: a relative import in a snippet with `path` resolves/unverifies correctly instead of always abstaining; existing syntax fields unchanged for path-less requests and no workspace read when `id` omitted; an unsupported language is `not_computed`, never `clean`; invalid paths and over-cap requests are typed errors.
  - Files: `src/routes/validation.rs`, `src/intelligence/snippet_binding.rs`, `src/action_catalog/analyze.rs`.
- **U2 — Snippet reference and call checking.** [stories/U2-snippet-references.md](stories/U2-snippet-references.md)
  - Deliverable: a **new scope-aware resolver** (the existing `check_references` is a name-only regex scan and is not reused for resolution): snippet-local bindings → target-file module scope and imports → workspace symbols reachable through imports → per-language builtins → statically known module-qualified receivers. Unresolved references become `unresolved_reference` issues with nearest-name suggestions; `snippet` mode severity `warning`, `file` mode `error`; Python supported, other languages `not_computed` with a reason; tri-state verdict with reasons.
  - Acceptance: hallucinated symbol in a workspace-grounded snippet is an issue naming the suggestion; locals, `self`, builtins and imported names produce no issue; a clean snippet is `valid`; an unresolvable language/context is `unverified`/`not_computed` with a reason.
  - Depends on U1. Files: `src/routes/validation.rs`, `src/intelligence/validation.rs`, `src/intelligence/claim_references.rs`, `src/symbols.rs`.
- **U3 — Snippet-as-file diff and breaking call sites.** [stories/U3-snippet-file.md](stories/U3-snippet-file.md)
  - Deliverable: `mode: "file"` compares the snippet's symbol outline against the current file at the workspace revision (added/removed/changed, parameter-token signature changes despite the 200-byte signature truncation) and lists workspace call sites that would break via reverse `Calls`/`Imports` graph edges matched through imports, with the graph's `Confidence`; test callers included; dynamic access makes the check `unverified`; read-only. Test run of the proposed file + test edits stays with `JobKind::Evaluate` (`evaluate.changes`, `evaluate.kind: "test"`).
  - Acceptance: a renamed/removed public function with a caller in the workspace yields a `breaking_call_site` issue with path, line and confidence; unchanged file yields none; no write occurs; documentation response names the evaluate path for running tests.
  - Depends on U1, U2. Files: `src/routes/validation.rs`, `src/symbols.rs`, `src/intelligence/graph.rs`, `src/action_catalog/analyze.rs`.

### H2 — Design and documentation (U4, U5)

- **U4 — `documentation` analysis family.** [stories/U4-documentation-family.md](stories/U4-documentation-family.md)
  - Deliverable: new `AnalyzeFamily::Documentation` (`coding.documentation/1`): doc coverage on public symbols (documented/total + percent), missing docs on public symbols, stale references in comments/docs (bounded heuristic extraction, findings marked `heuristic: true`), commented-out code, TODO/FIXME inventory, broken relative links, docs-sync for changed public API only when `changed` is supplied (else `not_computed`); coverage partition and degraded reporting; deterministic fix hints.
  - Acceptance: a tree with one documented and one undocumented public function reports 1/2 and the missing-doc finding; partial scope is reported incomplete, never clean; docs-sync without `changed` is `not_computed`.
  - Files: `src/domain.rs`, `src/runner/analysis.rs`, new docs-family module over `src/symbols.rs` / `src/intelligence/analysis_ext.rs`; adds `changed` to `AnalyzeSpec`.
- **U5 — `design` analysis family.** [stories/U5-design-family.md](stories/U5-design-family.md)
  - Deliverable: new `AnalyzeFamily::Design` (`coding.design/1`): nesting depth, parameter count, long function, boolean-flag parameters, wildcard imports, circular imports, typing hygiene (`Any`/`any`/`unknown`/`interface{}`, suppression inventory; "new suppressions" only with `changed`); graph facts recomputed in the Pod via `crate::intelligence::{graph, rules}` (cycles, dead code, `.coding/architecture.json` rule violations, fan-out bounds) folded in as findings; truncated graph → `complete: false`; deterministic fix hints.
  - Acceptance: each rule fires on a fixture tree with file:line and suggestion; architecture-rule violation appears as a design finding; thresholds are closed and bounded; truncated graph is degraded.
  - Files: `src/domain.rs`, `src/runner/analysis.rs`, `src/intelligence/rules.rs`, `src/intelligence/graph.rs`, new design-family module.

### H3 — Tests and coverage (U6)

- **U6 — `tests` analysis family.** [stories/U6-tests-family.md](stories/U6-tests-family.md)
  - Deliverable: new `AnalyzeFamily::Tests` (`coding.tests/1`) with a closed `TestsOptions` block: caller-supplied coverage report (≤ 32 MiB, any of the 8 formats), thresholds + `enforced`, optional `flaky_tests`, and the shared `changed` line ranges. Coverage threshold gate (lines/functions/branches, advisory|enforced, pass|fail|indeterminate), patch coverage on changed lines via bounded per-file line-hit maps extended in the coverage parsers (per-format capability table; clipped/truncated → `indeterminate`), coverage delta vs a base report, test-quality rules (skipped/ignored/xfail, assertion-free, source changed without mapped test via graph `Verifies` edges, supplied flaky list). Missing coverage/changed/flaky inputs are `indeterminate`/`not_computed` with a reason — the runner Pod has no service DB.
  - Acceptance: a coverage report below policy threshold fails the gate only when enforced; absent coverage yields `indeterminate`; a changed line with no hit yields a patch-coverage finding; a truncated line map yields `indeterminate`; a skipped test yields a test-quality finding; totals from the existing parsers are unchanged.
  - Depends on the shared `changed` option introduced with U4. Files: `src/domain.rs`, `src/runner/analysis.rs`, `src/runner/coverage.rs`, `src/testing/parsers.rs`.

### H4 — Data architecture (U7)

- **U7 — `data_architecture` analysis family.** [stories/U7-data-architecture-family.md](stories/U7-data-architecture-family.md)
  - Deliverable: new `AnalyzeFamily::DataArchitecture` (`coding.data_architecture/1`): static schema/migration rules (PK, FK without index, naming, nullability, orphan tables, migration ordering/gaps; rules without an input in the repo's ecosystem are `not_computed`), destructive-migration detection with an allow marker, migration immutability against a caller-supplied `applied` checksum manifest or `changed.base_revision` (absent → `not_computed`), schema-vs-migration drift via the Pod's throwaway PostgreSQL 19 (`src/runner/postgres.rs`; replay/query code is new; toolchain-gated; Pod failure is `not_computed`, never clean).
  - Acceptance: fixtures for each rule produce file:line findings; a migration changed after base or with a mismatched applied checksum is flagged; a missing manifest/base is `not_computed`; drift is reported only when the Postgres replay ran.
  - Files: `src/domain.rs`, `src/runner/analysis.rs`, `src/runner/postgres.rs`, data-model parser reuse.

### H5 — Report and console (U8)

- **U8 — Consolidated clean-code report and console views.** [stories/U8-clean-code-report.md](stories/U8-clean-code-report.md)
  - Deliverable: `coding.clean_code/1` summary shape derived from an analyze job's `analysis[]` (per-aspect counts by severity, headline metrics, gates, per-check status, findings with `file:line`; bounded inline, full lists by artifact; aspects absent from the run marked not-run and artifact-mode aspects carry inline counts + artifact pointer); action-catalog entry for the combined run; web console clean-code section and snippet-check view (`path`, code, `mode` → verdict/issues, submitted through a SvelteKit server action with no token in the client), plus a copyable `evaluate` request for the test-run path.
  - Acceptance: a run selecting the five clean-code families renders the summary in the console with no stored state; the snippet view shows verdict and issues; an incomplete aspect is rendered as degraded, not clean.
  - Depends on U1–U7. Files: `web/src/lib/insights/*`, `web/src/lib/jobs/*`, `src/action_catalog/analyze.rs`, report-shaping module.

### H6 — Dev environment (U9, U10, U11)

- **U9 — Dev-environment definition and resolution.** [stories/U9-dev-env-definition.md](stories/U9-dev-env-definition.md)
  - Deliverable: resolved `coding.dev_env_spec/1` from repository manifest `.coding/dev-env.json` → caller-supplied definition (conveyor/Claude session) → ecosystem detection; closed/bounded spec (image digest, optional Containerfile build cached by content hash, toolchains, setup commands, loopback services, non-secret env names/values, ports, resources, workdir); provenance recorded; typed 400 on invalid/over-cap/unallowlisted input and `dev_env_not_defined` when nothing resolves. Prior art: archived `coding-containers` toolchain profiles.
  - Acceptance: a repo manifest resolves and is recorded; when the repo has none a caller definition is used and provenance is `caller`; when neither exists detection picks the profile, unknown stacks are a typed error; malformed or over-cap manifests are refused before any Pod; image builds are cached by content digest.
  - Files: `src/domain.rs`, new dev-env module, `src/sandbox.rs`, `src/action_catalog/*`.
- **U10 — Workspace-bound persistent dev container.** [stories/U10-dev-container-lifecycle.md](stories/U10-dev-container-lifecycle.md)
  - Deliverable: `POST /api/dev-envs/{open,status,close,reopen}` binding one container to a workspace; persistent across calls (24 h idle / 7 d max, workspace delete closes); real git checkout from a bounded bare mirror with base history (git CLI works offline; no credentials in Pod); `sync` returns changed files and applies them as a workspace revision with `expected_revision` and read-only-root protection; non-root Restricted-PSS/kata sandbox, rootless Docker/buildkit, egress, resource caps, tenant isolation.
  - Acceptance: open binds the workspace revision and survives calls; sync returns and applies changes or refuses 409 on a stale revision; `git log`/`git merge-base` work in the checkout and no token exists in the Pod; read-only roots never sync; close/delete/reap tears down; non-root and no credentials are asserted.
  - Depends on U9. Files: `src/sessions/*`, `src/routes/sessions.rs`, `src/sandbox.rs`, `src/workspace_git.rs`, `migrations/`.
- **U11 — Dev-container commands, services and logs.** [stories/U11-dev-container-commands.md](stories/U11-dev-container-commands.md)
  - Deliverable: `POST /api/dev-envs/exec` (shell command or argv, `cwd`, bounded non-secret env, timeout, exit code/signal, bounded stdout/stderr with truncation, cancellation killing the process group); background commands (start/list/log-tail/stop); services (Postgres 19 throwaway, Redis, ≤ 8 custom loopback services, readiness probe, logs); rootless Docker build/compose; `coding.dev_exec/1` result.
  - Acceptance: shell exec returns exit code, duration and bounded output; cancellation stops the process without destroying the container; Postgres/Redis export the throwaway DSNs; custom services start, probe and stop; Docker build runs without credentials; over-cap/timeout requests are typed errors.
  - Depends on U10. Files: `src/sessions/*`, `src/routes/sessions.rs`, `src/runner/command.rs` (service rules).
### H7 — GitHub lifecycle and git parity (U12, U15)

- **U12 — GitHub issue/PR lifecycle completion.** [stories/U12-github-lifecycle.md](stories/U12-github-lifecycle.md)
  - Deliverable: new closed gateway ops on `POST /api/github` (read/write/admin classified, tenant allowlisted, bounded, audited): reviews/review comments/review threads list with resolution state; reply to a review comment and resolve/unresolve a thread; request reviewers/re-request; PR assignees and labels; draft toggle (mark-ready exists); auto-merge enable/disable; merge-queue enqueue/dequeue; read merge state; update branch (merge base/rebase); close/reopen PR and reopen issue (close exists); check-run annotations; workflow run jobs/steps and artifacts list/bounded download; tags/releases list/create; rulesets/branch protection read-only.
  - Acceptance: review threads are read with resolved state and can be replied to and resolved; auto-merge arm/disarm and queue enqueue/dequeue call GitHub and record outcomes; update-branch and close/reopen work; annotations and artifacts are bounded; releases/tags and ruleset reads are read/write classified; an out-of-allowlist repo is refused with a typed error before any GitHub call; the existing 48 ops keep their behaviour.
  - Files: `src/github_gateway.rs`, `src/routes/github.rs`, `src/domain.rs`, `src/action_catalog/gateway.rs`.
- **U15 — Workspace git parity.** [stories/U15-workspace-git-parity.md](stories/U15-workspace-git-parity.md)
  - Deliverable: workspace git **merge** (ff or merge commit) and **rebase** onto a fetched base (or GitHub update-branch); conflict report (paths + hunks) with conflict markers materialised for edit ops and `continue`/`abort`; **commit** with optional author/committer and explicit trailers (including `Signed-off-by`); fetch records a remote base; push refuses non-fast-forward and protected/default branches with typed recovery; workspace branch delete; tags via U12.
  - Acceptance: merging a moved base fast-forwards or creates a merge commit; a conflicting merge is reported with files/hunks, not auto-resolved, and continue/abort complete it; non-FF push is refused with the fetch+merge recovery; signed-off commits carry the trailer; protected-branch push is refused.
  - Files: `src/routes/git.rs`, `src/git/*`, `src/sessions/*` checkout refresh, `src/action_catalog/git.rs`.

### H8 — CI bridge and tenancy (U13, U14)

- **U13 — CI bridge and fast-gate recipes.** [stories/U13-ci-bridge.md](stories/U13-ci-bridge.md)
  - Deliverable: repo-declared `gates.fast[]` recipes (≤ 16) run in the dev container as `coding.gate_run/1` (`{name, argv, exit_code, signal, duration_ms, output_tail, truncated, fast: true}`); CI verdict only from `pulls_checks`/`commits_checks` and `job.ci_wait` bounded wait; workflow dispatch/run/log/rerun/cancel and a deterministic failure summary (failing check, first failing step, bounded log excerpt ≤ 16 KiB); evidence `{repo, head_sha, branch, pr?, run_id?, check_verdict, waited_ms}`; no stored workflow state.
  - Acceptance: a fast gate returns structured pass/fail/error and never claims CI green; dispatch + read + bounded wait returns a terminal state; a failing check maps to a bounded log excerpt; a missing check is never `passed`; a repo script that calls `gh` is not runnable in the container and its facts come from gateway ops.
  - Depends on U9, U10, U12. Files: dev-env module, `src/ci_wait.rs`, `src/github_gateway.rs`, `src/action_catalog/*`.
- **U14 — Per-tenant GitHub App and private-repo access.** [stories/U14-tenant-github-app.md](stories/U14-tenant-github-app.md)
  - Deliverable: tenant-scoped GitHub App configuration `{app_id, installation_id, private_key_ref, state}` and tenant allowlists `source_repos/output_repos/admin_repos/create_orgs` (legacy env vars become the default tenant); App selected per tenant+owner; installation tokens minted/cached service-side and never returned or put in a Pod; private repo import/fetch/tree/compare/push/PR flows use the tenant App; missing installation/revoked/unallowlisted fails closed (`github_app_not_installed` 403); tenant isolation for workspaces, dev-envs, jobs, mirrors and containers; audit of cross-tenant denials.
  - Acceptance: a private repo installable by tenant A imports and works for tenant A; tenant B cannot see or access it (404/403); a missing installation fails closed and never falls back to another tenant's or the legacy App; no token appears in any response or Pod spec; allowlist checks precede GitHub calls; audit records tenant, op, repo and outcome.
  - Depends on U12 for new ops. Files: `src/github_app.rs`, `src/allowlist.rs`, `src/routes/github.rs`, `src/tenant.rs`, `migrations/`, `src/action_catalog/*`.

## 4. Out of scope (fixed)

No workflow objects (findings lifecycle/triage, lanes, claims, agent sessions, approvals, questions), no session identity, no LLM in coding, no generated patches, no snippet execution in validation routes, no cross-language pattern similarity, no service-side lookup of coverage jobs or test history at analyze submit time. MCP tenant-wide "current workspace" pointers are documented as a caveat (pass the workspace explicitly), not changed.

Part II out of scope: no cluster/deploy/Flux/rollback ops (a future conveyor IT-operations application owns k8s/Flux), no `gh` CLI shim and no credentials in the dev container (repo scripts that shell out to `gh` stay CI-only), no server-side policy/hooks (claim before branch, one PR per unit, DoR, DCO, protected paths are a later `claude-fleet` PR), no replacement or augmentation of GitHub merge/approval decisions.

## 5. Decisions and open questions

| # | Question | Recommended default (used in this pack) | Owner may override with |
|---|---|---|---|
| D1 | How does the `tests` family receive coverage, changed lines and flaky history? | Caller-supplied inputs in `AnalyzeSpec.tests` + shared `changed`; runner stays DB-free; absent → `indeterminate`/`not_computed`. | Service-side resolution of a `coverage_job_id` / history lookup at submit time (larger change, touches job submission). |
| D2 | Fragment snippets: report unresolved names or only whole-file snippets? | Report in both modes, `warning` for `snippet` mode and `error` for `file` mode; locals/params/`self`/builtins/imported names resolved first so they never fire. | Make `snippet` mode abstain from reference checks unless `mode: "file"`. |
| D3 | Applied-migration immutability without a database | Compare against caller-supplied `applied` manifest or `changed.base_revision`; absent → `not_computed`. | Drop the check from v1 and keep destructive/static rules only. |
| D4 | Shared `changed` (base revision / changed lines) for patch coverage, untested changes, docs-sync, new suppressions | Add `changed` to `AnalyzeSpec`; checks needing it are `not_computed` without it. | Compute diffs only in a future PR-validation integration instead of `analyze`. |
| D5 | Snippet response contract | Bump to `coding.snippet_check/1` with additive fields; existing syntax fields unchanged. | Keep `coding.snippet_validation/1` and put verdict only under a new object (weaker versioning). |
| D6 | Boundary | Owner decision 2026-12-24: coding is the deterministic tool backend (information + execution + GitHub lifecycle); conveyor is full workforce management using coding tools; GitHub is the workflow; owner-managed Claude Code sessions also use coding tools. No workflow objects, session identity, LLM or deploy in coding. | Add workflow objects to coding (rejected by this decision). |
| D7 | Execution model | Owner decision: workspace-bound persistent repo dev container; arbitrary repo commands inside it; structured jobs remain for deterministic analysis. | Ephemeral per-command jobs or TTL-only containers. |
| D8 | Dev-env source | Owner decision: repository-declared toolchain definition, plus a caller-supplied definition (conveyor/Claude session) when the repo has none; prior art `coding-containers` toolchain profiles. | Coding-maintained profiles only or BYO image only. |
| D9 | Sandbox | Owner decision: non-root, no credentials in the Pod, git + rootless Docker/buildkit + package egress, all GitHub writes through coding routes; no `gh` shim. | `gh` shim, locked-down egress, or injected credentials. |
| D10 | Gate source | Owner decision: GitHub CI is the verdict; coding runs fast/affected gates for feedback and dispatches/reads checks, logs, reruns, bounded wait. | Coding as verdict or CI-only. |
| D11 | Human gates | Owner decision: GitHub is the surface (issue/PR create/update/comment/review/approval/closure); session stops or bounded-waits; no coding inbox. | Coding question/approval inbox or conveyor approvals. |
| D12 | Tenancy | Owner decision: one multi-tenant coding deployment; per-tenant GitHub App installation and tenant-scoped allowlists. | User token per caller or per-tenant coding instance. |
| D13 | Out of coding | Owner decision: hooks/agents/skills in a later `claude-fleet` PR after coding is implemented; no LLM review; deploy/k8s/Flux in a future conveyor IT-operations application; coding does not replace or augment GitHub. | — |

## 6. Notes on the data model

Part I: no new database tables or stores. Analysis findings remain in the job result (bounded inline plus artifact), comparisons are read-time computations over two job results or two revisions, and the consolidated report is a shaping function over `analysis[]`. See [ARCHITECTURE.md](ARCHITECTURE.md) §3.3.

Part II: two bounded stores only — `workspace_dev_envs` (resolved spec, provenance, image digest, state, pod reference, idle/max timestamps) and tenant-scoped GitHub App configuration with allowlists. No workflow tables, no plaintext credentials, no LLM state. See [ARCHITECTURE.md](ARCHITECTURE.md) §9.
