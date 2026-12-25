# source: coding docs/plans/clean-code/stories/U4-documentation-family.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: documentation analysis family

  @verify=CC-U4-01
  Scenario: a tree with one documented and one undocumented public function reports coverage 1/2 and names the missing doc
    Given a fixture tree with public function `documented` carrying a doc comment and public function `bare` carrying none
    When an `analyze` job requests family `documentation`
    Then `metrics` reports 1 documented of 2 public symbols (50%) and a `missing_doc` finding names `bare` with its file and line

  @verify=CC-U4-02
  Scenario: TODO comments and commented-out code are inventoried as findings
    Given a fixture file containing a `TODO:` comment and a block of commented-out code
    When the documentation family runs
    Then findings `todo_comment` and `commented_code` are returned with file, line and a fix hint string

  @verify=CC-U4-04
  Scenario: stale references are heuristic-marked and broken relative links are not
    Given a markdown doc referencing a non-existent `docs/missing.md` and a comment naming a symbol that does not exist in the workspace, plus a broken relative link `[x](../nope.md)`
    When the documentation family runs
    Then the stale-symbol finding carries `heuristic: true` and severity `warning`, while the broken relative link finding is exact, not heuristic, and names the missing target

  @verify=CC-U4-03
  Scenario: an incomplete scan reports degraded rather than clean
    Given a scope whose eligible files exceed the family's read cap
    When the documentation family runs
    Then coverage reports `complete: false` with the balancing partition (cap > 0) and the check is not reported clean

  @verify=CC-U4-05
  Scenario: docs-sync is not computed without a changed basis
    Given an `analyze` request for family `documentation` with no `changed` option
    When the family runs
    Then the `docs_sync` check is `not_computed` with a non-empty reason, other checks are computed, and the family's checks list shows both states
