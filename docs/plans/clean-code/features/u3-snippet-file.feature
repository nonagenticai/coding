# source: coding docs/plans/clean-code/stories/U3-snippet-file.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: snippet-as-file symbol diff and breaking call sites

  @verify=CC-U3-01
  Scenario: the symbol diff reports added, removed and signature-changed symbols
    Given a workspace file `app/domain/booking.py` defining `reserve_booking(client_id, slot_id)` and helper `fmt`
    When a snippet for that path changes the signature to `reserve_booking(client_id, slot_id, note)` and removes `fmt`
    Then the symbol diff lists `reserve_booking` as signature-changed and `fmt` as removed

  @verify=CC-U3-02
  Scenario: a breaking call site in the workspace is listed with its path and line
    Given another workspace file calls `fmt()` from the target file
    When the snippet removes `fmt` in `mode: "file"`
    Then the response lists a `breaking_call_site` issue naming the caller path, line, symbol `fmt`, reason `removed` and the graph confidence

  @verify=CC-U3-04
  Scenario: an unchanged file yields no breaking call sites
    Given a workspace and a `mode: "file"` snippet identical to the current file
    When it is validated
    Then the symbol diff reports no added, removed or changed symbols and the response has no `breaking_call_site` issues

  @verify=CC-U3-05
  Scenario: a dynamic caller makes the breaking-site check unverified rather than clean
    Given a workspace file that accesses a removed symbol dynamically (e.g. `getattr(module, "fmt")`) and is not connected by a `Calls` edge
    When the snippet removes `fmt` in `mode: "file"`
    Then the breaking-site check is `unverified` with a non-empty reason and the verdict is not `valid`

  @verify=CC-U3-06
  Scenario: signature changes are detected past the signature truncation length
    Given a file whose function signature exceeds 200 bytes and two snippets that differ only after byte 200 in the parameter list
    When each snippet is validated in `mode: "file"`
    Then the parameter-token comparison reports the change for the differing snippet and no change for the identical one

  @verify=CC-U3-03
  Scenario: file-mode validation is read-only and names the evaluate path for running tests
    Given a workspace at revision N
    When a `mode: "file"` snippet is validated
    Then the workspace revision is still N with an unchanged tree diff, and the response states that test execution is done through an `evaluate` job with `changes` and `kind: "test"`
