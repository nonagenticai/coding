# U2 — snippet reference and call checking with nearest-name suggestions

## Goal

A snippet posted against the loaded repository is checked by a new scope-aware resolver: references that resolve nowhere inside the snippet's bindings, the target file's module scope, the workspace symbols reachable through imports, or the language's builtins become `unresolved_reference` issues carrying the name, location, classification and a bounded nearest-name suggestion; locals, parameters, `self`, builtins and imported names never fire; unavailable context or unsupported languages are `unverified`/`not_computed`, never clean.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — adds a check to an existing validation route) |
| Benefits | enabling — closes the gap that posted snippets are syntax-checked only (`ARCHITECTURE.md` §2.1) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.1 | main@cd1941f |
| Code | `src/intelligence/validation.rs:601` `check_references` (name-only scan — **not** a scope-aware resolver) | main@cd1941f |
| Code | `src/intelligence/claim_references.rs:318,2717,2751` reference validators | main@cd1941f |
| Code | `src/symbols.rs:35-45` `Symbol` / `Outline` | main@cd1941f |
| Code | `src/routes/validation.rs:664` `/api/validation/references` | main@cd1941f |
| Test | `tests/clean_code_snippet.rs::snippet_unresolved_reference_reports_suggestion` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- `check_references` (`src/intelligence/validation.rs:601-680`) scans call-shaped tokens with a regex against one global set of symbol names declared in the scanned files plus a fixed builtin list; it is import-unaware and scope-unaware and resolves no stdlib or installed-package symbols. No suggestion exists for unresolved names. There is no reference check for a posted snippet.

## User story

As a Claude Code session whose generated snippet may not exist in the codebase, I want every unresolved symbol in a snippet reported with a nearest-name suggestion, so that hallucinations are caught before the snippet is applied to a file.

## Parts and acceptance criteria

### P1 — scope-aware resolution and unresolved references

The snippet resolver resolves references in this order: snippet-local bindings (assignments, parameters, comprehension targets, imports, defs/classes) → target-file module scope and its imports when `path` is set → workspace symbols reachable through the file's or snippet's resolved imports (module-path aware, not a global homonym set) → per-language builtin/keyword list → module-qualified receivers only when statically known (imported module or in-scope class/module). Each reference is classified `resolved_in_snippet | resolved_in_file | resolved_in_workspace_import | builtin | import_external_unverified | unresolved`. Only `unresolved` produces an issue `{rule: "unresolved_reference", severity, path?, line, column, name, reference_kind, suggestion?}` with at most 3 suggestions from bounded edit-distance over same-kind workspace symbols (tie-break: same directory/module, then lexicographic). In `snippet` mode unresolved references are `warning` (the snippet may be a fragment); in `file` mode they are `error`.

@verify=CC-U2-01
Scenario: a hallucinated symbol in a workspace-grounded snippet is reported with a suggestion
  Given a workspace that defines `reserve_booking` in `app/domain/booking.py` and a snippet for `app/domain/service.py` that imports it
  When a snippet calls `reserve_bookingg(...)` with `id` and `path` set
  Then the result has verdict `issues`, an `unresolved_reference` issue naming `reserve_bookingg` with line, column and severity `warning`, and a suggestion near `reserve_booking`
Verify: `tests/clean_code_snippet.rs::snippet_unresolved_reference_reports_suggestion` — proves CC-U2-01

@verify=CC-U2-02
Scenario: a snippet whose references all resolve is valid
  Given a snippet that defines and calls only its own symbols plus one symbol imported from an existing workspace module
  When it is validated with `id` and `path`
  Then the verdict is `valid` with no issues
Verify: `tests/clean_code_snippet.rs::snippet_clean_is_valid` — proves CC-U2-02

@verify=CC-U2-04
Scenario: locals, parameters, self, builtins and imported names never fire
  Given a Python snippet containing a function with parameters, a local assignment and a comprehension variable, a method referencing `self`, a builtin call (`len`) and a name imported from a workspace module
  When it is validated with `id` and `path`
  Then no `unresolved_reference` issue is raised for any of them
Verify: `tests/clean_code_snippet.rs::snippet_locals_self_builtins_and_imports_do_not_fire` — proves CC-U2-04

@verify=CC-U2-05
Scenario: suggestions are bounded, ranked and deterministic
  Given a snippet calling an unknown name close to three workspace symbols of the same kind
  When it is validated twice with the same inputs
  Then the suggestion list has at most 3 entries, is ordered nearest-first with the same-directory tie-break, and is identical across runs
Verify: `tests/clean_code_snippet.rs::snippet_suggestions_are_bounded_and_deterministic` — proves CC-U2-05

### P2 — honesty on absent context and language support

Python is fully supported. Other languages run syntax and import binding only; the reference check reports `not_computed` with reason `no reference resolver for <language>`. A reference to an imported external package name is `import_external_unverified` and makes the verdict `unverified` when no issue exists. Neither is ever `valid`.

@verify=CC-U2-03
Scenario: an unresolvable context is reported as not clean with a reason
  Given a snippet in a language with no reference resolver, or with no workspace supplied
  When it is validated
  Then the reference check is `not_computed` or `unverified` with a non-empty reason, and the verdict is not `valid`
Verify: `tests/clean_code_snippet.rs::snippet_unverifiable_context_is_not_clean` — proves CC-U2-03

@verify=CC-U2-06
Scenario: a non-Python snippet is syntax-checked and its reference check is not computed
  Given a Rust snippet with `language: "rust"` and a valid workspace `path`
  When it is validated
  Then the syntax check is computed, the reference check is `not_computed` with reason `no reference resolver for rust`, and the verdict is `not_computed` or `unverified`, never `valid`
Verify: `tests/clean_code_snippet.rs::snippet_non_python_reference_check_not_computed` — proves CC-U2-06

## Dependencies

- U1 (the `path` and `mode` request fields and the `coding.snippet_check/1` response shape).

## Out of scope

- Type inference or attribute/method resolution on dynamically typed receivers; resolution is name-and-import based.
- Reference resolution for languages other than Python (reported `not_computed`, not guessed).
- Reusing or extending the regex `check_references` scan for snippets; it stays as it is for workspace files.
- Applying fixes: suggestions are hints only, the snippet is never edited.

## Definition of ready

- [ ] **Independent** — adds a resolver module and wires it into `src/routes/validation.rs`; the workspace/reference modules are read, not modified beyond additive helpers.
- [ ] **Negotiable** — the issue shape (rule id, suggestion field, severity by mode) is fixed; edit-distance metric and suggestion limits are settled at delivery.
- [ ] **Valuable** — catches hallucinated symbols before they are applied, closing the Python `ReferenceValidator` parity gap named in `ARCHITECTURE.md` §1.
- [ ] **Estimable** — baseline `main@cd1941f`; the route, outline, binding and claim-suggestion sources are cited in References.
- [ ] **Small** — one issue, one branch, one PR; one resolver over the existing snippet route.
- [ ] **Testable** — each scenario names a test target in `tests/clean_code_snippet.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U2-01` — unresolved reference reported with suggestion | to fill at delivery (`tests/clean_code_snippet.rs::snippet_unresolved_reference_reports_suggestion`) |
| `CC-U2-02` — clean snippet is valid | to fill at delivery (`tests/clean_code_snippet.rs::snippet_clean_is_valid`) |
| `CC-U2-03` — unresolvable context is not clean | to fill at delivery (`tests/clean_code_snippet.rs::snippet_unverifiable_context_is_not_clean`) |
| `CC-U2-04` — locals, self, builtins, imports do not fire | to fill at delivery (`tests/clean_code_snippet.rs::snippet_locals_self_builtins_and_imports_do_not_fire`) |
| `CC-U2-05` — suggestions bounded and deterministic | to fill at delivery (`tests/clean_code_snippet.rs::snippet_suggestions_are_bounded_and_deterministic`) |
| `CC-U2-06` — non-Python reference check not computed | to fill at delivery (`tests/clean_code_snippet.rs::snippet_non_python_reference_check_not_computed`) |
