# source: coding docs/plans/clean-code/stories/U5-design-family.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: design analysis family

  @verify=CC-U5-01
  Scenario: design rules fire on fixture trees with file, line and hint
    Given fixture functions exceeding the configured nesting depth and parameter count, a wildcard import and a function returning `Any`
    When an `analyze` job requests family `design`
    Then findings for nesting depth, parameter count, wildcard import and typing hygiene are returned with path, line and a non-empty hint

  @verify=CC-U5-02
  Scenario: an architecture-rule violation appears as a design finding
    Given a workspace with `.coding/architecture.json` forbidding an import edge that a file makes
    When the design family runs
    Then a design finding with the architecture rule name and the offending file and line is returned

  @verify=CC-U5-04
  Scenario: a truncated graph makes the family degraded
    Given a tree whose graph exceeds the graph builder's node/edge cap
    When the design family runs
    Then the graph-derived checks are reported `unverified` with a truncation reason, coverage reports `complete: false`, and the family is not reported clean

  @verify=CC-U5-03
  Scenario: unknown or out-of-range design options are refused
    Given an analyze request selecting family `design` with an unknown option field or a threshold above its maximum
    When the job input is validated
    Then the request is refused with a typed input error naming the field
