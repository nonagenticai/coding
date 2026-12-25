# source: coding docs/plans/clean-code/stories/U6-tests-family.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: tests analysis family (coverage gate, patch coverage, test quality)

  @verify=CC-U6-01
  Scenario: the coverage gate is tri-state and enforced only when the policy says so
    Given a coverage result below the repo threshold and a `tests` family request with `enforced: false`, then the same request with `enforced: true`
    When each request runs
    Then the gate verdict is `fail` in both, the check fails only in the enforced run, and a missing coverage report yields `indeterminate`

  @verify=CC-U6-05
  Scenario: a request without coverage input reports the gate indeterminate and is not clean
    Given an `analyze` request selecting family `tests` with no `coverage` option
    When the family runs
    Then the coverage gate is `indeterminate` with a non-empty reason, patch coverage and delta are `not_computed`, and the family is not reported clean

  @verify=CC-U6-02
  Scenario: a changed line with no test hit is reported as patch-coverage finding
    Given a coverage report with line hits for a workspace file and a `changed` line range containing one uncovered line
    When the `tests` family runs with that base range
    Then a `patch_coverage` finding names the file and the uncovered changed line

  @verify=CC-U6-06
  Scenario: a truncated or line-less coverage map makes patch coverage indeterminate
    Given a coverage input in an Istanbul summary-only format, and a second input whose line-hit map is capped
    When the `tests` family runs with `changed` supplied
    Then patch coverage is `indeterminate` with a non-empty reason naming the format or truncation in each case, and is not reported clean

  @verify=CC-U6-07
  Scenario: each of the eight parsers states whether it yields line hits
    Given the existing fixture reports for all eight coverage formats
    When the extended parsers run
    Then each result reports its line-hit capability (available, derived from ranges/segments, or unavailable), lcov and coverage.py JSON yield line hits, Istanbul summary yields none, and every existing totals and per-file metric equals the current output

  @verify=CC-U6-03
  Scenario: skipped tests and unmapped source changes are reported
    Given a test marked skipped and a changed source file that has no mapped test in the graph
    When the `tests` family runs with `changed` supplied
    Then findings `skipped_test` and `untested_change` are returned with path and line

  @verify=CC-U6-08
  Scenario: flaky and untested-change checks need their inputs
    Given a `tests` family request with no `flaky_tests` and no `changed`, and a second request supplying both
    When each runs
    Then the first reports the flaky and untested-change checks `not_computed` with reasons, and the second reports a finding for the supplied flaky test and for the changed source file

  @verify=CC-U6-04
  Scenario: coverage parser totals are unchanged by line-hit retention
    Given the existing fixture reports for all eight formats
    When the extended parsers run
    Then every existing totals and per-file metric equals the current output, and line-hit maps are bounded with an explicit truncation flag when capped
