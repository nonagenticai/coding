# U8 — consolidated clean-code report and web console views

## Goal

A `coding.clean_code/1` summary shape is derived from an analyze job's `analysis[]` (duplication, design, documentation, data_architecture, tests): per-aspect finding counts by severity, headline metrics, gate verdicts, per-check status and findings with `file:line` — with aspects absent from the run marked not-run and artifact-mode aspects carrying inline counts plus an artifact pointer; the action catalog exposes a combined clean-code run, and the web console renders the summary plus a snippet-check view submitted through a SvelteKit server action (no licence token in the client) — with no stored state and degraded aspects shown as degraded.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — response shaping and console rendering) |
| Benefits | enabling — makes the five clean-code aspects reviewable in one view for the refactoring workflows (`ARCHITECTURE.md` §3.2, §3.4) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.2, §3.4 | main@cd1941f |
| Code | `src/action_catalog/analyze.rs:1119` `validation.snippet` catalog entries | main@cd1941f |
| Code | `web/src/lib/insights/analyses-section.svelte`, `web/src/lib/insights/loader.server.ts` and `web/src/lib/jobs/*` result parsers | main@cd1941f |
| Code | `web/src/routes/projects/[id]/insights` (`+page.server.ts`, `+page.svelte`) | main@cd1941f |
| Test | `tests/clean_code_report.rs::clean_code_summary_aggregates_five_aspects` | to create |
| Test | `web/tests/unit/clean-code.test.ts::clean_code_summary_renders_from_job_result` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Each analyze family has its own result rendering; there is no consolidated summary shape, no clean-code action and no snippet-check view (`web/src/lib/insights/*`); insights data reaches the browser through the server loader (`loader.server.ts`), not a client token.

## User story

As a user of the coding console reviewing a repository's clean-code state, I want one clean-code summary derived from the analyze run and a snippet-check form, so that I can see all five aspects and test a posted snippet without storing anything.

## Parts and acceptance criteria

### P1 — summary shaping and catalog entry

The summary is a pure function over `analysis[]` (no store): per aspect counts by severity, headline metrics, gate verdicts, per-check status and findings with `file:line`; bounded inline with full lists by artifact; the catalog exposes the combined clean-code analyze action. Aspects not present in the run's `families` are marked `not_run`, an aspect with `complete: false` is `degraded`, and an aspect run with `report: "artifact"` contributes its bounded inline counts plus an artifact pointer.

@verify=CC-U8-01
Scenario: the clean-code summary aggregates the five aspects from one analyze result
  Given an analyze job result whose `analysis[]` contains duplication, design, documentation, data_architecture and tests items
  When the clean-code summary is derived
  Then each aspect appears with severity counts, metrics, gate verdict, per-check status and its findings, and an aspect with `complete: false` is marked degraded
Verify: `tests/clean_code_report.rs::clean_code_summary_aggregates_five_aspects` — proves CC-U8-01

@verify=CC-U8-04
Scenario: missing and artifact-mode aspects are represented honestly
  Given an analyze result with duplication run in `report: "artifact"` mode and no `data_architecture` item
  When the clean-code summary is derived
  Then the duplication aspect carries its bounded inline counts and an artifact pointer, and the data_architecture aspect is marked `not_run`, not clean
Verify: `tests/clean_code_report.rs::clean_code_summary_marks_not_run_and_artifact_aspects` — proves CC-U8-04

### P2 — console rendering

The console project insights render the summary and every new family from the real job result (no fixture data), and show degraded aspects as degraded.

@verify=CC-U8-02
Scenario: the console renders the clean-code summary from a job result
  Given a captured analyze job result with the five aspects
  When the clean-code view is rendered in the project insights
  Then all five aspects render with counts and a degraded aspect carries its degraded marker, with no fixture data
Verify: `web/tests/unit/clean-code.test.ts::clean_code_summary_renders_from_job_result` — proves CC-U8-02

### P3 — snippet-check view

The console snippet-check form takes a workspace, a path and code (optional `mode: file`), calls `/api/validation/snippet` through a SvelteKit server form action using the server-side API client (`loader.server.ts` pattern), renders verdict and issues, and offers a copyable `evaluate` request (`changes`, `kind: "test"`) for running tests. The licence token is never embedded in the client-rendered page or bundle.

@verify=CC-U8-03
Scenario: the snippet-check view shows the verdict and issues and the evaluate request
  Given a workspace id, a file path and a snippet with an unresolved reference
  When the user submits the snippet-check form
  Then the view shows the verdict `issues`, the unresolved-reference row with its suggestion, and a copyable `evaluate` request naming the changes and `kind: "test"`
Verify: `web/tests/unit/snippet-check.test.ts::snippet_check_view_renders_verdict_and_issues` — proves CC-U8-03

@verify=CC-U8-05
Scenario: the snippet-check form keeps the licence token server-side
  Given the project insights page with the snippet-check form
  When the page HTML and client bundle are rendered
  Then neither contains the licence token, and the submission executes as a server action that calls the validation API
Verify: `web/tests/unit/snippet-check.test.ts::snippet_check_form_uses_server_action_without_client_token` — proves CC-U8-05

## Dependencies

- U1–U7 (the snippet fields and the four new families).

## Out of scope

- Storing summary state, finding triage or history; the summary is derived per read.
- Calling the API directly from the browser with a token.
- Replacing or embedding per-family result components; the clean-code section renders alongside them.
- Rendering full artifact contents inline; artifact-mode aspects show counts plus a pointer.

## Definition of ready

- [ ] **Independent** — shapes responses and adds console components; no serializer, enum or parser file of U1–U7 is modified.
- [ ] **Negotiable** — the summary content is fixed; the exact component layout and copy are settled at delivery.
- [ ] **Valuable** — gives the refactoring reviewer one view over the five clean-code aspects and the snippet check.
- [ ] **Estimable** — baseline `main@cd1941f`; catalog, insight panel and result-parser paths are cited.
- [ ] **Small** — one issue, one branch, one PR; one summary function and two console views.
- [ ] **Testable** — each scenario names a Rust or web unit-test target.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U8-01` — summary aggregates five aspects | to fill at delivery (`tests/clean_code_report.rs::clean_code_summary_aggregates_five_aspects`) |
| `CC-U8-02` — console renders summary | to fill at delivery (`web/tests/unit/clean-code.test.ts::clean_code_summary_renders_from_job_result`) |
| `CC-U8-03` — snippet-check view | to fill at delivery (`web/tests/unit/snippet-check.test.ts::snippet_check_view_renders_verdict_and_issues`) |
| `CC-U8-04` — not-run and artifact aspects honest | to fill at delivery (`tests/clean_code_report.rs::clean_code_summary_marks_not_run_and_artifact_aspects`) |
| `CC-U8-05` — snippet form uses server action, no client token | to fill at delivery (`web/tests/unit/snippet-check.test.ts::snippet_check_form_uses_server_action_without_client_token`) |
