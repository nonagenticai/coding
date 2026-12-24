# U3 — snippet-as-file symbol diff and breaking call sites

## Goal

A snippet posted with `mode: "file"` and a workspace `path` is compared against the current file at the workspace revision: its symbols are diffed (added, removed, changed, parameter-token signature changes even past the 200-byte signature truncation) and workspace call sites that would break are listed from the code graph's reverse `Calls`/`Imports` edges matched through imports, with the edge `Confidence`; dynamic access makes the check `unverified`; the check is read-only and running tests of the proposed edit stays with the existing `evaluate` job path.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — additive snippet mode over existing graph and symbol primitives) |
| Benefits | enabling — gives an agent a pre-apply impact check for a file replacement (`ARCHITECTURE.md` §3.1) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.1 | main@cd1941f |
| Code | `src/symbols.rs:35-45` `Symbol` (`signature` truncated at `:27` `MAX_SIGNATURE_BYTES = 200`) | main@cd1941f |
| Code | `src/intelligence/graph.rs:18,208,238` graph, `EdgeKind::{Calls, Imports, Verifies}`, `Confidence` | main@cd1941f |
| Code | `src/routes/validation.rs:946` `/api/analysis/call-graph`, `src/routes/workspaces.rs:2151` graph route | main@cd1941f |
| Code | `src/domain.rs:630` `EvaluateSpec` (`evaluate.changes`, `evaluate.kind`) | main@cd1941f |
| Test | `tests/clean_code_snippet.rs::snippet_file_lists_breaking_call_sites` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Snippet validation has no file comparison; a proposed file edit is trialled only through `JobKind::Evaluate` (`src/domain.rs:630`). The graph already carries `Calls`, `Imports`, `Verifies` edges and a `Confidence` value; `Symbol.signature` is truncated at 200 bytes.

## User story

As a Claude Code session about to replace a file with generated code, I want the snippet compared with the current file and every breaking workspace call site listed, so that I know the blast radius before applying the edit.

## Parts and acceptance criteria

### P1 — symbol diff and breaking call sites

`mode: "file"` outlines the snippet and the current file at the workspace revision and reports added, removed and changed symbols. Signatures are compared by parsed parameter/return tokens (not the raw string, which is truncated at 200 bytes); a signature that cannot be compared is `unverified`, not `unchanged`. Breaking call sites come from the graph's reverse `Calls`/`Imports` edges to removed or signature-changed symbols, matched through imports (caller imports the target module/file) rather than by global name; test files are included as callers; each site is `{rule: "breaking_call_site", path, line, symbol, reason: removed | signature_changed, confidence}` using the graph's `Confidence`. Dynamic access the graph cannot resolve (e.g. `getattr`, attribute dispatch) makes the breaking-site check `unverified` with a reason.

@verify=CC-U3-01
Scenario: the symbol diff reports added, removed and signature-changed symbols
  Given a workspace file `app/domain/booking.py` defining `reserve_booking(client_id, slot_id)` and helper `fmt`
  When a snippet for that path changes the signature to `reserve_booking(client_id, slot_id, note)` and removes `fmt`
  Then the symbol diff lists `reserve_booking` as signature-changed and `fmt` as removed
Verify: `tests/clean_code_snippet.rs::snippet_file_symbol_diff_reports_signature_change` — proves CC-U3-01

@verify=CC-U3-02
Scenario: a breaking call site in the workspace is listed with its path and line
  Given another workspace file calls `fmt()` from the target file
  When the snippet removes `fmt` in `mode: "file"`
  Then the response lists a `breaking_call_site` issue naming the caller path, line, symbol `fmt`, reason `removed` and the graph confidence
Verify: `tests/clean_code_snippet.rs::snippet_file_lists_breaking_call_sites` — proves CC-U3-02

@verify=CC-U3-04
Scenario: an unchanged file yields no breaking call sites
  Given a workspace and a `mode: "file"` snippet identical to the current file
  When it is validated
  Then the symbol diff reports no added, removed or changed symbols and the response has no `breaking_call_site` issues
Verify: `tests/clean_code_snippet.rs::snippet_file_unchanged_has_no_breaking_sites` — proves CC-U3-04

@verify=CC-U3-05
Scenario: a dynamic caller makes the breaking-site check unverified rather than clean
  Given a workspace file that accesses a removed symbol dynamically (e.g. `getattr(module, "fmt")`) and is not connected by a `Calls` edge
  When the snippet removes `fmt` in `mode: "file"`
  Then the breaking-site check is `unverified` with a non-empty reason and the verdict is not `valid`
Verify: `tests/clean_code_snippet.rs::snippet_file_dynamic_caller_is_unverified` — proves CC-U3-05

@verify=CC-U3-06
Scenario: signature changes are detected past the signature truncation length
  Given a file whose function signature exceeds 200 bytes and two snippets that differ only after byte 200 in the parameter list
  When each snippet is validated in `mode: "file"`
  Then the parameter-token comparison reports the change for the differing snippet and no change for the identical one
Verify: `tests/clean_code_snippet.rs::snippet_file_compares_parameters_beyond_signature_truncation` — proves CC-U3-06

### P2 — read-only and the execution boundary

The file-mode check never modifies the workspace and changes no revision; the response and documentation name `JobKind::Evaluate` (`evaluate.changes` including any test-file edit, `evaluate.kind: "test"`) as the path that runs tests of the proposed edit.

@verify=CC-U3-03
Scenario: file-mode validation is read-only and names the evaluate path for running tests
  Given a workspace at revision N
  When a `mode: "file"` snippet is validated
  Then the workspace revision is still N with an unchanged tree diff, and the response states that test execution is done through an `evaluate` job with `changes` and `kind: "test"`
Verify: `tests/clean_code_snippet.rs::snippet_file_is_read_only_and_points_to_evaluate` — proves CC-U3-03

## Dependencies

- U1 (path/mode fields, contract id), U2 (reference-check result shape and resolver).

## Out of scope

- Executing the snippet or running tests inside the validation route — that is a `JobKind::Evaluate` job.
- Applying the edit or bumping the workspace revision.
- Resolving dynamically dispatched callers (reported `unverified`, not guessed).
- Guaranteeing completeness of the graph over dynamic languages; the response states the graph's confidence and truncation.

## Definition of ready

- [ ] **Independent** — reads `src/symbols.rs` and `src/intelligence/graph.rs`; writes only the snippet file-mode handler in `src/routes/validation.rs` and its tests; no other unit touches those hunks.
- [ ] **Negotiable** — the outcome is fixed; the diff representation and call-site issue fields are settled at delivery.
- [ ] **Valuable** — a file replacement posted by an agent gets a pre-apply impact list instead of discovering broken callers after editing.
- [ ] **Estimable** — baseline `main@cd1941f`; symbol outline, graph edges/confidence and `EvaluateSpec` are cited in References.
- [ ] **Small** — one issue, one branch, one PR; one snippet mode and its tests.
- [ ] **Testable** — every scenario names a test target in `tests/clean_code_snippet.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U3-01` — symbol diff reports changes | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_symbol_diff_reports_signature_change`) |
| `CC-U3-02` — breaking call sites listed | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_lists_breaking_call_sites`) |
| `CC-U3-03` — read-only and names evaluate path | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_is_read_only_and_points_to_evaluate`) |
| `CC-U3-04` — unchanged file has no breaking sites | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_unchanged_has_no_breaking_sites`) |
| `CC-U3-05` — dynamic caller is unverified | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_dynamic_caller_is_unverified`) |
| `CC-U3-06` — signature comparison past truncation | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_compares_parameters_beyond_signature_truncation`) |
