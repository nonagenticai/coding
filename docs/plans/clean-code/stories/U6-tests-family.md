# U6 — `tests` analysis family (coverage gate, patch coverage, test quality)

## Goal

`analyze` gains a deterministic `tests` family (`coding.tests/1`) driven by a closed `TestsOptions` input block — caller-supplied coverage report, thresholds and `enforced`, optional flaky-test names, and the shared `changed` line ranges — that evaluates a tri-state coverage threshold gate (lines/functions/branches, advisory|enforced), computes patch coverage on changed lines from bounded per-file line-hit maps extended in the existing coverage parsers, reports coverage delta against a base report, and flags test-quality defects (skipped/ignored/xfail, assertion-free, source changed without a mapped test, supplied flaky names). Missing inputs are `indeterminate`/`not_computed` with a reason; the runner Pod has no service database.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — one new `AnalyzeFamily` variant, one option block, one additive parser field) |
| Benefits | enabling — makes the "clean tests and sufficient coverage" aspect measurable (`ARCHITECTURE.md` §2.2) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.2, §3.3 | main@cd1941f |
| Code | `src/runner/coverage.rs:64,95,118` coverage structs and parsers | main@cd1941f |
| Code | `src/testing/parsers.rs:379-394` coverage format dispatch | main@cd1941f |
| Code | `src/testing/history.rs:1-20` test history and flaky (service-side, `PgPool` — not reachable from the runner) | main@cd1941f |
| Code | `src/domain.rs:707` `AnalyzeFamily`; `:1027` `AnalyzeSpec`; `:3595` `validate_analyze_options`; `src/runner/analysis.rs:397` dispatch | main@cd1941f |
| Test | `tests/clean_code_tests.rs::tests_coverage_gate_is_tri_state_and_enforced_only_when_set` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Coverage parsers return per-file and total metrics only (`src/runner/coverage.rs:64-118`); coverage exists only as the `result.coverage` of a `test` job (`input.options.coverage`), never in an `analyze` input; `AnalyzeSpec` has no coverage, changed-lines or history field; test history lives in the service Postgres (`src/testing/history.rs`). There is no coverage gate, no patch coverage and no test-quality rule in `analyze`.

## User story

As a caller running clean-code analysis on a loaded repository, I want a tests family to gate coverage, measure coverage on the lines a change touches, and flag weak tests, so that test adequacy is an evidence-backed `analysis[]` result.

## Parts and acceptance criteria

### P1 — options input contract and coverage gate

`AnalyzeSpec.tests` is a closed `TestsOptions` struct: `coverage` (bounded report text ≤ 32 MiB in any of the 8 supported formats, or a pre-summarised `coverage_lines`/`coverage_pct`), `thresholds.{lines_bp,functions_bp,branches_bp}`, `enforced: bool` (default false), `flaky_tests: Vec<String>`, `base_coverage` (optional second report for the delta). The gate is tri-state (`pass | fail | indeterminate`) and fails the check only when `enforced: true`; an absent or unparseable coverage report yields `indeterminate` with a reason, never a pass.

@verify=CC-U6-01
Scenario: the coverage gate is tri-state and enforced only when the policy says so
  Given a coverage result below the repo threshold and a `tests` family request with `enforced: false`, then the same request with `enforced: true`
  When each request runs
  Then the gate verdict is `fail` in both, the check fails only in the enforced run, and a missing coverage report yields `indeterminate`
Verify: `tests/clean_code_tests.rs::tests_coverage_gate_is_tri_state_and_enforced_only_when_set` — proves CC-U6-01

@verify=CC-U6-05
Scenario: a request without coverage input reports the gate indeterminate and is not clean
  Given an `analyze` request selecting family `tests` with no `coverage` option
  When the family runs
  Then the coverage gate is `indeterminate` with a non-empty reason, patch coverage and delta are `not_computed`, and the family is not reported clean
Verify: `tests/clean_code_tests.rs::tests_family_without_coverage_input_is_indeterminate` — proves CC-U6-05

### P2 — patch coverage on bounded line-hit maps

The coverage parsers retain a bounded per-file line-hit map (covered and missing lines, capped, explicit `truncated` flag; totals unchanged). Patch coverage joins the map with the shared `changed` line ranges; a changed line with no hit is a `patch_coverage` finding. A format that carries no line data (Istanbul `coverage-summary.json`), a file clipped by `MAX_COVERAGE_FILES = 500`, a truncated map or an absent `changed` option yields `indeterminate` with a reason.

@verify=CC-U6-02
Scenario: a changed line with no test hit is reported as patch-coverage finding
  Given a coverage report with line hits for a workspace file and a `changed` line range containing one uncovered line
  When the `tests` family runs with that base range
  Then a `patch_coverage` finding names the file and the uncovered changed line
Verify: `tests/clean_code_tests.rs::tests_patch_coverage_flags_uncovered_changed_line` — proves CC-U6-02

@verify=CC-U6-06
Scenario: a truncated or line-less coverage map makes patch coverage indeterminate
  Given a coverage input in an Istanbul summary-only format, and a second input whose line-hit map is capped
  When the `tests` family runs with `changed` supplied
  Then patch coverage is `indeterminate` with a non-empty reason naming the format or truncation in each case, and is not reported clean
Verify: `tests/clean_code_tests.rs::tests_patch_coverage_indeterminate_on_truncated_or_lineless_map` — proves CC-U6-06

@verify=CC-U6-07
Scenario: each of the eight parsers states whether it yields line hits
  Given the existing fixture reports for all eight coverage formats
  When the extended parsers run
  Then each result reports its line-hit capability (available, derived from ranges/segments, or unavailable), lcov and coverage.py JSON yield line hits, Istanbul summary yields none, and every existing totals and per-file metric equals the current output
Verify: `tests/clean_code_tests.rs::coverage_parser_line_hit_capability_per_format` — proves CC-U6-07

### P3 — test-quality rules

Skipped/ignored/xfail tests, assertion-free tests, source changed with no mapped test (graph `Verifies` edges; requires `changed`) and flaky tests from the supplied `flaky_tests` list are findings with file and line. Absent `flaky_tests` or `changed` makes the corresponding check `not_computed`.

@verify=CC-U6-03
Scenario: skipped tests and unmapped source changes are reported
  Given a test marked skipped and a changed source file that has no mapped test in the graph
  When the `tests` family runs with `changed` supplied
  Then findings `skipped_test` and `untested_change` are returned with path and line
Verify: `tests/clean_code_tests.rs::tests_quality_rules_report_skipped_and_unmapped_source` — proves CC-U6-03

@verify=CC-U6-08
Scenario: flaky and untested-change checks need their inputs
  Given a `tests` family request with no `flaky_tests` and no `changed`, and a second request supplying both
  When each runs
  Then the first reports the flaky and untested-change checks `not_computed` with reasons, and the second reports a finding for the supplied flaky test and for the changed source file
Verify: `tests/clean_code_tests.rs::tests_flaky_and_untested_checks_need_inputs` — proves CC-U6-08

### P4 — parser compatibility

Adding bounded line-hit maps does not change any existing parsed total or per-file metric.

@verify=CC-U6-04
Scenario: coverage parser totals are unchanged by line-hit retention
  Given the existing fixture reports for all eight formats
  When the extended parsers run
  Then every existing totals and per-file metric equals the current output, and line-hit maps are bounded with an explicit truncation flag when capped
Verify: `tests/clean_code_tests.rs::coverage_parser_totals_unchanged_with_line_hits` — proves CC-U6-04

## Dependencies

- Shared `changed` option on `AnalyzeSpec` (introduced by U4); absent → patch coverage and untested-change checks `not_computed`. U8 consumes the family's result.

## Out of scope

- Running tests inside the analyze job, or looking up a prior coverage job or the service test-history DB from the runner (v1 inputs are caller-supplied).
- Storing coverage deltas or flaky state; all comparisons are read-time.
- Coverage thresholds enforced as a merge gate anywhere outside this family's `enforced` verdict.
- Re-deriving line hits from formats that do not expose them (reported `indeterminate`).

## Definition of ready

- [ ] **Independent** — modifies `src/runner/coverage.rs` and its parser fixtures plus a new `tests` family module and `TestsOptions`; no other unit writes coverage parser code or the `tests` module.
- [ ] **Negotiable** — gate vocabulary and rule ids are fixed; threshold option shape and line-map caps are settled at delivery.
- [ ] **Valuable** — closes the coverage-gate, patch-coverage and test-quality gaps named in `ARCHITECTURE.md` §2.2.
- [ ] **Estimable** — baseline `main@cd1941f`; parser structs, dispatch, history location and enum anchors are cited.
- [ ] **Small** — one issue, one branch, one PR; one analysis family plus one additive parser field.
- [ ] **Testable** — every scenario names a test target in `tests/clean_code_tests.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U6-01` — coverage gate tri-state and enforced | to fill at delivery (`tests/clean_code_tests.rs::tests_coverage_gate_is_tri_state_and_enforced_only_when_set`) |
| `CC-U6-02` — patch coverage finding | to fill at delivery (`tests/clean_code_tests.rs::tests_patch_coverage_flags_uncovered_changed_line`) |
| `CC-U6-03` — skipped test and unmapped change | to fill at delivery (`tests/clean_code_tests.rs::tests_quality_rules_report_skipped_and_unmapped_source`) |
| `CC-U6-04` — parser totals unchanged | to fill at delivery (`tests/clean_code_tests.rs::coverage_parser_totals_unchanged_with_line_hits`) |
| `CC-U6-05` — no coverage input is indeterminate | to fill at delivery (`tests/clean_code_tests.rs::tests_family_without_coverage_input_is_indeterminate`) |
| `CC-U6-06` — truncated/lineless map is indeterminate | to fill at delivery (`tests/clean_code_tests.rs::tests_patch_coverage_indeterminate_on_truncated_or_lineless_map`) |
| `CC-U6-07` — per-format line-hit capability | to fill at delivery (`tests/clean_code_tests.rs::coverage_parser_line_hit_capability_per_format`) |
| `CC-U6-08` — flaky/untested need inputs | to fill at delivery (`tests/clean_code_tests.rs::tests_flaky_and_untested_checks_need_inputs`) |
