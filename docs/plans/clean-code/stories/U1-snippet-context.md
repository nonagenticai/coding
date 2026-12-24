# U1 — context-aware snippet validation (path, language inference, relative imports)

## Goal

`/api/validation/snippet` and `/api/validation/snippets` accept an optional workspace file `path` and a `mode` (`snippet` | `file`) so a snippet is checked in the context of the file it is for: language inferred from the path, relative imports resolved against the file's package, and the response contract (`coding.snippet_check/1`) carries `verdict`, `checks[]` and `issues[]` as additive fields while existing syntax fields and path-less callers keep their behaviour.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — additive request fields on an existing validation route) |
| Benefits | enabling — closes the snippet hallucination-detection gap named in `docs/plans/clean-code/ARCHITECTURE.md` §2.1 |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.1 | main@cd1941f |
| Code | `src/routes/validation.rs:100` `SnippetRequest` | main@cd1941f |
| Code | `src/routes/validation.rs:355` `/api/validation/snippet`, `:388` `/api/validation/snippets` | main@cd1941f |
| Code | `src/intelligence/snippet_binding.rs:142` `analyze_python_imports` | main@cd1941f |
| Code | `src/action_catalog/analyze.rs:720,1119` `validation.snippet` | main@cd1941f |
| Test | `tests/clean_code_snippet.rs::snippet_path_resolves_relative_import` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- `SnippetRequest` carries `{language, code, id?}` only (`src/routes/validation.rs:100-109`); `analyze_python_imports` accepts a file path but the route passes none, so relative imports stay `unverifiable` (`src/intelligence/snippet_binding.rs:142`, `:1404`). The response is the syntax report `coding.snippet_validation/1` only.

## User story

As a Claude Code session working on a file in a loaded repository, I want to post a code snippet with the workspace path it is meant for, so that the coding app checks the snippet against that file's real context instead of a context-less language parse.

## Parts and acceptance criteria

### P1 — `path`, `mode` and the snippet contract version

`SnippetRequest` and `SnippetItemRequest` gain `path: Option<String>` (workspace-relative, `validate_path`-checked, invalid → typed 400) and `mode: Option<"snippet" | "file">`; `language` becomes optional when `path` is set and is inferred from the extension (explicit language wins); unknown fields stay refused. The response gains `verdict` (`valid | issues | unverified | not_computed`), `checks[]` and `issues[]` as additive fields under contract id `coding.snippet_check/1`; existing syntax fields keep their names and values.

@verify=CC-U1-01
Scenario: a snippet posted for a workspace path resolves its relative imports against that file's package
  Given a workspace whose tree contains package module `app/domain/booking.py`
  When the caller posts a snippet containing `from .booking import reserve` with `id` and `path: "app/domain/service.py"`
  Then the import binding resolves `.booking` to `app.domain.booking` instead of reporting it unverifiable
Verify: `tests/clean_code_snippet.rs::snippet_path_resolves_relative_import` — proves CC-U1-01

@verify=CC-U1-02
Scenario: language is inferred from the path when the caller omits it
  Given a snippet whose `path` ends in `.py`
  When the caller posts the snippet without an explicit `language`
  Then the response reports language `python` and runs the Python syntax check
Verify: `tests/clean_code_snippet.rs::snippet_language_inferred_from_path` — proves CC-U1-02

@verify=CC-U1-03
Scenario: a snippet without a path keeps its syntax fields and reads no workspace
  Given a request with only `language` and `code`
  When the caller posts it to `/api/validation/snippet`
  Then the syntax fields of the response equal the current parse report, no workspace is read, and the response carries the `coding.snippet_check/1` contract id
Verify: `tests/clean_code_snippet.rs::snippet_without_path_keeps_contract` — proves CC-U1-03

@verify=CC-U1-05
Scenario: an invalid workspace path is refused
  Given a snippet with `path: "../etc/passwd"` or an absolute path
  When the caller posts it to `/api/validation/snippet`
  Then the request is refused with a typed 400 naming the path and no workspace file is read
Verify: `tests/clean_code_snippet.rs::snippet_invalid_path_is_rejected` — proves CC-U1-05

@verify=CC-U1-06
Scenario: file mode without a path or workspace is refused
  Given a snippet with `mode: "file"` and a missing `path` or a missing `id`
  When the caller posts it to `/api/validation/snippet`
  Then the request is refused with a typed 400 naming the missing field
Verify: `tests/clean_code_snippet.rs::snippet_file_mode_requires_path_and_id` — proves CC-U1-06

@verify=CC-U1-07
Scenario: batch items carry their own path and mode
  Given a `/api/validation/snippets` batch whose items set different `path` values with the batch `id`
  When the caller posts the batch
  Then each item is checked against its own path context and the batch report echoes the resolved language per item
Verify: `tests/clean_code_snippet.rs::snippet_batch_items_use_their_own_path` — proves CC-U1-07

@verify=CC-U1-08
Scenario: existing size caps are enforced
  Given a snippet over 256 KiB or a batch over 32 items or 512 KiB
  When the caller posts it
  Then the request is refused with a typed 400 naming the cap
Verify: `tests/clean_code_snippet.rs::snippet_caps_are_enforced` — proves CC-U1-08

### P2 — catalog and MCP surface

The `validation.snippet` and `validation.snippets` catalog actions expose `path` and `mode` (and omit the `language` requirement when `path` is present), so the generated MCP and CLI tools carry the new fields.

@verify=CC-U1-04
Scenario: the catalog actions expose path and mode
  Given the action catalog built from `src/action_catalog/analyze.rs`
  When a caller reads the `validation.snippet` field descriptors
  Then it declares optional `path` and `mode` and accepts a request without `language` when `path` is set
Verify: `tests/action_catalog_fixes.rs::validation_snippet_catalog_carries_path_and_mode` — proves CC-U1-04

## Dependencies

- None. U2 and U3 depend on this unit.

## Out of scope

- Reference resolution and suggestions (U2); symbol diff and breaking call sites (U3).
- Any workspace write or revision change; snippet execution.
- Keeping the response byte-identical to the old contract: the contract id bumps to `coding.snippet_check/1`; only existing syntax field names/values are preserved.

## Definition of ready

- [ ] **Independent** — touches only `src/routes/validation.rs`, `src/intelligence/snippet_binding.rs` (call site) and `src/action_catalog/analyze.rs`; no other unit writes those hunks.
- [ ] **Negotiable** — the outcome (path-aware context) is fixed; exact response field names for resolved language are settled at delivery.
- [ ] **Valuable** — removes the gap that relative imports in posted snippets are always unverifiable (`src/routes/validation.rs:355` route never passes a path).
- [ ] **Estimable** — baseline is `main@cd1941f`; three request structs, one binding call, two catalog builders are named in References.
- [ ] **Small** — one issue, one branch, one PR; one request-contract extension and its catalog mirror.
- [ ] **Testable** — every scenario names a Rust test target in `tests/clean_code_snippet.rs` or `tests/action_catalog_fixes.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U1-01` — relative import resolves with path | to fill at delivery (`tests/clean_code_snippet.rs::snippet_path_resolves_relative_import`) |
| `CC-U1-02` — language inferred from path | to fill at delivery (`tests/clean_code_snippet.rs::snippet_language_inferred_from_path`) |
| `CC-U1-03` — path-omitted syntax fields unchanged, contract bump | to fill at delivery (`tests/clean_code_snippet.rs::snippet_without_path_keeps_contract`) |
| `CC-U1-04` — catalog exposes path and mode | to fill at delivery (`tests/action_catalog_fixes.rs::validation_snippet_catalog_carries_path_and_mode`) |
| `CC-U1-05` — invalid path refused | to fill at delivery (`tests/clean_code_snippet.rs::snippet_invalid_path_is_rejected`) |
| `CC-U1-06` — file mode requires path and id | to fill at delivery (`tests/clean_code_snippet.rs::snippet_file_mode_requires_path_and_id`) |
| `CC-U1-07` — batch items use their own path | to fill at delivery (`tests/clean_code_snippet.rs::snippet_batch_items_use_their_own_path`) |
| `CC-U1-08` — size caps enforced | to fill at delivery (`tests/clean_code_snippet.rs::snippet_caps_are_enforced`) |
