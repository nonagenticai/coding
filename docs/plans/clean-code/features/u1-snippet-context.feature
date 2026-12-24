# source: coding docs/plans/clean-code/stories/U1-snippet-context.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: context-aware snippet validation (path, language inference, relative imports)

  @verify=CC-U1-01
  Scenario: a snippet posted for a workspace path resolves its relative imports against that file's package
    Given a workspace whose tree contains package module `app/domain/booking.py`
    When the caller posts a snippet containing `from .booking import reserve` with `id` and `path: "app/domain/service.py"`
    Then the import binding resolves `.booking` to `app.domain.booking` instead of reporting it unverifiable

  @verify=CC-U1-02
  Scenario: language is inferred from the path when the caller omits it
    Given a snippet whose `path` ends in `.py`
    When the caller posts the snippet without an explicit `language`
    Then the response reports language `python` and runs the Python syntax check

  @verify=CC-U1-03
  Scenario: a snippet without a path keeps its syntax fields and reads no workspace
    Given a request with only `language` and `code`
    When the caller posts it to `/api/validation/snippet`
    Then the syntax fields of the response equal the current parse report, no workspace is read, and the response carries the `coding.snippet_check/1` contract id

  @verify=CC-U1-05
  Scenario: an invalid workspace path is refused
    Given a snippet with `path: "../etc/passwd"` or an absolute path
    When the caller posts it to `/api/validation/snippet`
    Then the request is refused with a typed 400 naming the path and no workspace file is read

  @verify=CC-U1-06
  Scenario: file mode without a path or workspace is refused
    Given a snippet with `mode: "file"` and a missing `path` or a missing `id`
    When the caller posts it to `/api/validation/snippet`
    Then the request is refused with a typed 400 naming the missing field

  @verify=CC-U1-07
  Scenario: batch items carry their own path and mode
    Given a `/api/validation/snippets` batch whose items set different `path` values with the batch `id`
    When the caller posts the batch
    Then each item is checked against its own path context and the batch report echoes the resolved language per item

  @verify=CC-U1-08
  Scenario: existing size caps are enforced
    Given a snippet over 256 KiB or a batch over 32 items or 512 KiB
    When the caller posts it
    Then the request is refused with a typed 400 naming the cap

  @verify=CC-U1-04
  Scenario: the catalog actions expose path and mode
    Given the action catalog built from `src/action_catalog/analyze.rs`
    When a caller reads the `validation.snippet` field descriptors
    Then it declares optional `path` and `mode` and accepts a request without `language` when `path` is set
