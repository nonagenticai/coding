# U4 — `documentation` analysis family

## Goal

`analyze` gains a deterministic `documentation` family (`coding.documentation/1`) reporting doc coverage on public symbols (documented/total and percent), missing docs on public symbols, stale references in comments/docs (bounded heuristic extraction, marked `heuristic: true`), commented-out code, a TODO/FIXME inventory, broken relative links and docs-sync for a changed public API (only when the shared `changed` option is supplied) — with a coverage partition and degraded reporting, and deterministic fix hints.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — one new variant of the closed `AnalyzeFamily` enum plus the shared `changed` option) |
| Benefits | enabling — makes the "clean code comments and documentation" aspect of the refactoring request measurable (`ARCHITECTURE.md` §2.2) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.2 | main@cd1941f |
| Code | `src/domain.rs:707` `AnalyzeFamily`; `:1027` `AnalyzeSpec` (adds `changed`) | main@cd1941f |
| Code | `src/runner/analysis.rs:397` analyze dispatch, `:123` applicability | main@cd1941f |
| Code | `src/symbols.rs:35-45` outline; `src/intelligence/analysis_ext.rs:504` docs generation | main@cd1941f |
| Code | `src/intelligence/claim_references.rs:318` reference validators (reused for stale-reference checks) | main@cd1941f |
| Test | `tests/clean_code_documentation.rs::documentation_reports_doc_coverage` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- `AnalyzeFamily` has no documentation variant (`src/domain.rs:707-738`); docs generation exists at `/api/analysis/docs` (`src/routes/validation.rs:809-1027` area) but has no coverage measure or rule findings; `AnalyzeSpec` has no `changed`/base option.

## User story

As a caller running clean-code analysis on a loaded repository, I want a documentation family that measures public-symbol doc coverage and lists documentation defects, so that missing or stale documentation is a measured result and not hand-written.

## Parts and acceptance criteria

### P1 — doc coverage and missing docs

The family returns documented/total public symbols and a percentage in `metrics`, and a `missing_doc` finding per undocumented public symbol with `path` and line range.

@verify=CC-U4-01
Scenario: a tree with one documented and one undocumented public function reports coverage 1/2 and names the missing doc
  Given a fixture tree with public function `documented` carrying a doc comment and public function `bare` carrying none
  When an `analyze` job requests family `documentation`
  Then `metrics` reports 1 documented of 2 public symbols (50%) and a `missing_doc` finding names `bare` with its file and line
Verify: `tests/clean_code_documentation.rs::documentation_reports_doc_coverage` — proves CC-U4-01

### P2 — inventories and stale references

The family reports `todo_comment` (TODO/FIXME), `commented_code`, `stale_reference` and `broken_relative_link` findings, each with rule id, file, line and a deterministic fix hint. Stale references are found by bounded heuristic extraction of code spans, workspace-relative paths (`path`, `path:line`) and symbol-shaped tokens from markdown and code comments, checked against the workspace file/symbol outline via the claim-reference validators; every such finding carries `heuristic: true` and unmatched tokens are `warning`. Broken relative markdown links are exact and not heuristic.

@verify=CC-U4-02
Scenario: TODO comments and commented-out code are inventoried as findings
  Given a fixture file containing a `TODO:` comment and a block of commented-out code
  When the documentation family runs
  Then findings `todo_comment` and `commented_code` are returned with file, line and a fix hint string
Verify: `tests/clean_code_documentation.rs::documentation_inventories_todos_and_commented_code` — proves CC-U4-02

@verify=CC-U4-04
Scenario: stale references are heuristic-marked and broken relative links are not
  Given a markdown doc referencing a non-existent `docs/missing.md` and a comment naming a symbol that does not exist in the workspace, plus a broken relative link `[x](../nope.md)`
  When the documentation family runs
  Then the stale-symbol finding carries `heuristic: true` and severity `warning`, while the broken relative link finding is exact, not heuristic, and names the missing target
Verify: `tests/clean_code_documentation.rs::documentation_marks_heuristic_stale_refs_and_exact_links` — proves CC-U4-04

### P3 — coverage completeness honesty

Every eligible in-scope file is accounted for in the coverage partition; an incomplete scan marks the family degraded and never reports clean.

@verify=CC-U4-03
Scenario: an incomplete scan reports degraded rather than clean
  Given a scope whose eligible files exceed the family's read cap
  When the documentation family runs
  Then coverage reports `complete: false` with the balancing partition (cap > 0) and the check is not reported clean
Verify: `tests/clean_code_documentation.rs::documentation_partial_scope_is_degraded` — proves CC-U4-03

### P4 — docs-sync needs a diff basis

`docs-sync` (changed public API without matching doc change) runs only when the request supplies the shared `changed` option (base revision or changed lines); without it the check is `not_computed` with a non-empty reason and the family is not reported clean for it.

@verify=CC-U4-05
Scenario: docs-sync is not computed without a changed basis
  Given an `analyze` request for family `documentation` with no `changed` option
  When the family runs
  Then the `docs_sync` check is `not_computed` with a non-empty reason, other checks are computed, and the family's checks list shows both states
Verify: `tests/clean_code_documentation.rs::documentation_docs_sync_not_computed_without_changed` — proves CC-U4-05

## Dependencies

- None functionally. Introduces the shared `changed` option on `AnalyzeSpec` also used by U5, U6 and U7. U8 consumes the family's result.

## Out of scope

- Semantic prose analysis or doc-quality grading (structure, spelling, style) — only presence, inventories, links and bounded token references.
- Storing findings or doc coverage history; comparisons are read-time.
- Generating documentation text; fix hints are deterministic strings.
- Running docs-sync without a caller-supplied diff basis.

## Definition of ready

- [ ] **Independent** — adds a variant to `src/domain.rs` and a family arm in `src/runner/analysis.rs` plus a new module; no shared-file overlap with U5–U7 beyond the two enum/dispatch lines and the `changed` option, which this unit introduces.
- [ ] **Negotiable** — the finding rules and metrics are fixed; exact rule ids and threshold defaults are settled at delivery.
- [ ] **Valuable** — turns documentation quality into `analysis[]` output the console and conveyor can read.
- [ ] **Estimable** — baseline `main@cd1941f`; dispatch, enum and outline sources are cited in References.
- [ ] **Small** — one issue, one branch, one PR; one analysis family.
- [ ] **Testable** — each scenario names a test target in `tests/clean_code_documentation.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U4-01` — doc coverage 1/2 and missing_doc finding | to fill at delivery (`tests/clean_code_documentation.rs::documentation_reports_doc_coverage`) |
| `CC-U4-02` — TODO and commented-code inventory | to fill at delivery (`tests/clean_code_documentation.rs::documentation_inventories_todos_and_commented_code`) |
| `CC-U4-03` — incomplete scan is degraded | to fill at delivery (`tests/clean_code_documentation.rs::documentation_partial_scope_is_degraded`) |
| `CC-U4-04` — heuristic stale refs vs exact links | to fill at delivery (`tests/clean_code_documentation.rs::documentation_marks_heuristic_stale_refs_and_exact_links`) |
| `CC-U4-05` — docs-sync not computed without changed | to fill at delivery (`tests/clean_code_documentation.rs::documentation_docs_sync_not_computed_without_changed`) |
