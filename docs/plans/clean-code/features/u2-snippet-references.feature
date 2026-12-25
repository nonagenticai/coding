# source: coding docs/plans/clean-code/stories/U2-snippet-references.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: snippet reference and call checking with nearest-name suggestions

  @verify=CC-U2-01
  Scenario: a hallucinated symbol in a workspace-grounded snippet is reported with a suggestion
    Given a workspace that defines `reserve_booking` in `app/domain/booking.py` and a snippet for `app/domain/service.py` that imports it
    When a snippet calls `reserve_bookingg(...)` with `id` and `path` set
    Then the result has verdict `issues`, an `unresolved_reference` issue naming `reserve_bookingg` with line, column and severity `warning`, and a suggestion near `reserve_booking`

  @verify=CC-U2-02
  Scenario: a snippet whose references all resolve is valid
    Given a snippet that defines and calls only its own symbols plus one symbol imported from an existing workspace module
    When it is validated with `id` and `path`
    Then the verdict is `valid` with no issues

  @verify=CC-U2-04
  Scenario: locals, parameters, self, builtins and imported names never fire
    Given a Python snippet containing a function with parameters, a local assignment and a comprehension variable, a method referencing `self`, a builtin call (`len`) and a name imported from a workspace module
    When it is validated with `id` and `path`
    Then no `unresolved_reference` issue is raised for any of them

  @verify=CC-U2-05
  Scenario: suggestions are bounded, ranked and deterministic
    Given a snippet calling an unknown name close to three workspace symbols of the same kind
    When it is validated twice with the same inputs
    Then the suggestion list has at most 3 entries, is ordered nearest-first with the same-directory tie-break, and is identical across runs

  @verify=CC-U2-03
  Scenario: an unresolvable context is reported as not clean with a reason
    Given a snippet in a language with no reference resolver, or with no workspace supplied
    When it is validated
    Then the reference check is `not_computed` or `unverified` with a non-empty reason, and the verdict is not `valid`

  @verify=CC-U2-06
  Scenario: a non-Python snippet is syntax-checked and its reference check is not computed
    Given a Rust snippet with `language: "rust"` and a valid workspace `path`
    When it is validated
    Then the syntax check is computed, the reference check is `not_computed` with reason `no reference resolver for rust`, and the verdict is `not_computed` or `unverified`, never `valid`
