# source: coding docs/plans/clean-code/stories/U8-clean-code-report.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: consolidated clean-code report and web console views

  @verify=CC-U8-01
  Scenario: the clean-code summary aggregates the five aspects from one analyze result
    Given an analyze job result whose `analysis[]` contains duplication, design, documentation, data_architecture and tests items
    When the clean-code summary is derived
    Then each aspect appears with severity counts, metrics, gate verdict, per-check status and its findings, and an aspect with `complete: false` is marked degraded

  @verify=CC-U8-04
  Scenario: missing and artifact-mode aspects are represented honestly
    Given an analyze result with duplication run in `report: "artifact"` mode and no `data_architecture` item
    When the clean-code summary is derived
    Then the duplication aspect carries its bounded inline counts and an artifact pointer, and the data_architecture aspect is marked `not_run`, not clean

  @verify=CC-U8-02
  Scenario: the console renders the clean-code summary from a job result
    Given a captured analyze job result with the five aspects
    When the clean-code view is rendered in the project insights
    Then all five aspects render with counts and a degraded aspect carries its degraded marker, with no fixture data

  @verify=CC-U8-03
  Scenario: the snippet-check view shows the verdict and issues and the evaluate request
    Given a workspace id, a file path and a snippet with an unresolved reference
    When the user submits the snippet-check form
    Then the view shows the verdict `issues`, the unresolved-reference row with its suggestion, and a copyable `evaluate` request naming the changes and `kind: "test"`

  @verify=CC-U8-05
  Scenario: the snippet-check form keeps the licence token server-side
    Given the project insights page with the snippet-check form
    When the page HTML and client bundle are rendered
    Then neither contains the licence token, and the submission executes as a server action that calls the validation API
