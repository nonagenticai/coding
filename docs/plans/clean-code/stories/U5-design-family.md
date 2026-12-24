# U5 — `design` analysis family

## Goal

`analyze` gains a deterministic `design` family (`coding.design/1`) reporting function length, parameter count, nesting depth, boolean-flag parameters, wildcard imports, circular imports and typing hygiene (including a suppression inventory; new suppressions only with the shared `changed` option) as findings, folding graph facts recomputed in the Pod via `crate::intelligence::{graph, rules}` (cycles, dead code, `.coding/architecture.json` rule violations) into the same finding shape, with closed bounded options, degraded reporting on a truncated graph and deterministic fix hints.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — one new variant of the closed `AnalyzeFamily` enum) |
| Benefits | enabling — makes the "clean design and strongly typed function definitions" aspect measurable (`ARCHITECTURE.md` §2.2) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.2 | main@cd1941f |
| Code | `src/domain.rs:707` `AnalyzeFamily`; `:1027` `AnalyzeSpec`; `:3595` `validate_analyze_options` | main@cd1941f |
| Code | `src/runner/analysis.rs:397,123` dispatch and applicability | main@cd1941f |
| Code | `src/intelligence/rules.rs:760,849` `.coding/architecture.json` rules; `src/intelligence/graph.rs:18` graph builder, `EdgeKind`, `Confidence` | main@cd1941f |
| Code | `src/routes/validation.rs:736` `/api/validation/architecture-rules` | main@cd1941f |
| Test | `tests/clean_code_design.rs::design_rules_fire_on_fixtures` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- `AnalyzeFamily` has no design variant (`src/domain.rs:707-738`); architecture rules run as a separate validation route (`src/routes/validation.rs:736`); graph analyses are separate job kinds; none of these appear as `analyze` findings.

## User story

As a caller running clean-code analysis on a loaded repository, I want a design family that reports design and typing defects as `analysis[]` findings, so that the design aspect of the refactoring is measured from one deterministic run.

## Parts and acceptance criteria

### P1 — design and typing rules as findings

Each rule has a fixture that fires with `rule`, `severity`, `path`, `start_line`/`end_line` and a deterministic `hint` string. Typing hygiene covers `Any`/`any`/`unknown`/`interface{}` and a suppression inventory (`# type: ignore`, `@ts-ignore`, `as any`, `#[allow]`) counted per file/rule; "new suppressions" is computed only when the shared `changed` option is supplied.

@verify=CC-U5-01
Scenario: design rules fire on fixture trees with file, line and hint
  Given fixture functions exceeding the configured nesting depth and parameter count, a wildcard import and a function returning `Any`
  When an `analyze` job requests family `design`
  Then findings for nesting depth, parameter count, wildcard import and typing hygiene are returned with path, line and a non-empty hint
Verify: `tests/clean_code_design.rs::design_rules_fire_on_fixtures` — proves CC-U5-01

### P2 — graph facts folded in

The family recomputes the code graph and architecture-rule evaluation from the tree inside the Pod using the library modules `crate::intelligence::{graph, rules}` (not stored job results), bounded by their node/edge caps. Cycle, dead-code and architecture-rule violations appear as design findings with the same shape; when the graph is truncated the family reports `complete: false`.

@verify=CC-U5-02
Scenario: an architecture-rule violation appears as a design finding
  Given a workspace with `.coding/architecture.json` forbidding an import edge that a file makes
  When the design family runs
  Then a design finding with the architecture rule name and the offending file and line is returned
Verify: `tests/clean_code_design.rs::design_folds_architecture_rule_violations` — proves CC-U5-02

@verify=CC-U5-04
Scenario: a truncated graph makes the family degraded
  Given a tree whose graph exceeds the graph builder's node/edge cap
  When the design family runs
  Then the graph-derived checks are reported `unverified` with a truncation reason, coverage reports `complete: false`, and the family is not reported clean
Verify: `tests/clean_code_design.rs::design_truncated_graph_is_degraded` — proves CC-U5-04

### P3 — closed bounded options

Design options (thresholds, enabled rules) are a closed struct (`deny_unknown_fields`) with bounded values, validated in `validate_analyze_options` and refused when the family is not selected; an unknown field or out-of-range threshold is rejected by input validation.

@verify=CC-U5-03
Scenario: unknown or out-of-range design options are refused
  Given an analyze request selecting family `design` with an unknown option field or a threshold above its maximum
  When the job input is validated
  Then the request is refused with a typed input error naming the field
Verify: `tests/clean_code_design.rs::design_options_are_closed_and_bounded` — proves CC-U5-03

## Dependencies

- Shared `changed` option (introduced by U4) for "new suppressions"; absent → inventory only. U8 consumes the family's result.

## Out of scope

- Generating code changes or patches; fix hints are static strings.
- A new graph engine — the family calls the existing graph/rules modules and inherits their caps.
- Language-agnostic type inference beyond syntax-level annotation and suppression patterns.
- Comparing findings across runs (no stored baseline).

## Definition of ready

- [ ] **Independent** — adds a variant and options to `src/domain.rs` and a dispatch arm plus module in `src/runner/analysis.rs`; ordering with U4/U6/U7 is the roadmap's sequence on the enum lines.
- [ ] **Negotiable** — the rule list and finding shape are fixed; default thresholds and rule ids are settled at delivery.
- [ ] **Valuable** — closes the design/typing gap that hunts and complexity metrics leave unmeasured.
- [ ] **Estimable** — baseline `main@cd1941f`; rule source, enum, dispatch and validation anchors are cited.
- [ ] **Small** — one issue, one branch, one PR; one analysis family.
- [ ] **Testable** — every scenario names a test target in `tests/clean_code_design.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U5-01` — design rules fire with hints | to fill at delivery (`tests/clean_code_design.rs::design_rules_fire_on_fixtures`) |
| `CC-U5-02` — architecture rules folded in | to fill at delivery (`tests/clean_code_design.rs::design_folds_architecture_rule_violations`) |
| `CC-U5-03` — options closed and bounded | to fill at delivery (`tests/clean_code_design.rs::design_options_are_closed_and_bounded`) |
| `CC-U5-04` — truncated graph is degraded | to fill at delivery (`tests/clean_code_design.rs::design_truncated_graph_is_degraded`) |
