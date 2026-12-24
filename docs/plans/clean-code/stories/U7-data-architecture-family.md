# U7 — `data_architecture` analysis family

## Goal

`analyze` gains a deterministic `data_architecture` family (`coding.data_architecture/1`) reporting schema and migration rules (missing PK, FK without index, naming, nullability, orphan tables, migration ordering/gaps — each `not_computed` when the repo's ecosystem supplies no parseable model/migration source), destructive-migration detection with an allow marker, migration immutability against a caller-supplied `applied` checksum manifest or the shared `changed.base_revision` (absent → `not_computed`), and schema-vs-migration drift by replaying migrations against the Pod's throwaway PostgreSQL 19 — with a failed or unsupported replay reported as `not_computed`, never clean.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (no architecture change — one new `AnalyzeFamily` variant over existing schema primitives) |
| Benefits | enabling — makes the "clean data architecture and design" aspect measurable (`ARCHITECTURE.md` §2.2) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §3.2, §3.3 | main@cd1941f |
| Code | `src/routes/validation.rs:843` `/api/analysis/data-models` | main@cd1941f |
| Code | `src/parity_schema.rs:348` schema parity job; `src/runner/postgres.rs:1-40` throwaway PostgreSQL 19 (starts cluster only) | main@cd1941f |
| Code | `src/domain.rs:707` `AnalyzeFamily`; `:1027` `AnalyzeSpec`; `:3595` `validate_analyze_options`; `src/runner/analysis.rs:397` dispatch | main@cd1941f |
| Test | `tests/clean_code_data_architecture.rs::data_architecture_rules_report_schema_findings` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Data-model and schema parity primitives exist (`src/routes/validation.rs:843`, `src/parity_schema.rs:348`); `src/runner/postgres.rs` starts a throwaway cluster and exports `TEST_DATABASE_URL` but has no migration-replay or query API; no migration/schema rule family in `analyze`; a repository contains no record of which migrations were applied.

## User story

As a caller running clean-code analysis on a loaded repository, I want a data-architecture family that reports schema and migration defects and schema drift, so that the data-architecture aspect of the refactoring is an evidence-backed analysis result.

## Parts and acceptance criteria

### P1 — schema and migration rules

Static rules over the migration set and declared models return findings with `rule`, `path`, line and a deterministic hint. Model sources are the repo's parseable declarations (SQL DDL files, or models parsed by the existing data-models parser for the ecosystem); when a rule's input does not exist (e.g. no model source, no migration files) that rule is `not_computed` with a reason. An orphan table is a table created by migrations that no parsed model references, only evaluated when a model source exists.

@verify=CC-U7-01
Scenario: schema and migration rules produce file-and-line findings
  Given a fixture migration set with an unindexed foreign key, an orphan table referenced by no model and a numbering gap, and a fixture model source declaring the other tables
  When the `data_architecture` family runs
  Then findings are returned for the unindexed FK, the orphan table and the migration gap with their migration file and line
Verify: `tests/clean_code_data_architecture.rs::data_architecture_rules_report_schema_findings` — proves CC-U7-01

@verify=CC-U7-04
Scenario: rules without an input are not computed, never clean
  Given a fixture repository with migrations but no parseable model source, and a second request with neither migrations nor models
  When the `data_architecture` family runs
  Then the orphan-table rule is `not_computed` with a non-empty reason in the first case, all schema rules are `not_computed` in the second, and neither family result is reported clean
Verify: `tests/clean_code_data_architecture.rs::data_architecture_rules_without_inputs_are_not_computed` — proves CC-U7-04

### P2 — immutability and destructive-migration rules

Migration immutability compares migration-file checksums against a caller-supplied `applied: [{path, checksum}]` manifest or the tree at the `changed.base_revision`; a migration present at the base or in the manifest whose content changed is `migration_changed_after_base`. Without either input the check is `not_computed`. A destructive statement (DROP/ALTER removing a column, table or constraint) is a `destructive_migration` finding unless the statement carries the allow marker `-- coding: allow-destructive`.

@verify=CC-U7-02
Scenario: a changed migration checksum and a destructive migration are flagged
  Given a fixture migration whose content differs from its `applied` manifest checksum, and a second migration dropping a column without an allow marker
  When the family runs
  Then findings `migration_changed_after_base` and `destructive_migration` are returned with file and line
Verify: `tests/clean_code_data_architecture.rs::data_architecture_flags_checksum_change_and_destructive_migration` — proves CC-U7-02

@verify=CC-U7-05
Scenario: the allow marker exempts a destructive statement and missing immutability inputs abstain
  Given a migration dropping a column with the `-- coding: allow-destructive` marker, and a run with neither `applied` nor `changed.base_revision`
  When the family runs
  Then the marked migration yields no `destructive_migration` finding, and the immutability check is `not_computed` with a non-empty reason
Verify: `tests/clean_code_data_architecture.rs::data_architecture_allow_marker_and_missing_manifest` — proves CC-U7-05

### P3 — drift only when the replay ran

The family replays the migration set against the Pod's throwaway PostgreSQL 19 (new replay/query code over `src/runner/postgres.rs`) and diffs the resulting schema against the declared models. The check runs only for toolchains with an executable migration path (plain SQL files, or an installed migration tool); otherwise, or when the Pod or database fails, the drift check is `not_computed` with the reason, never clean.

@verify=CC-U7-03
Scenario: schema drift is not computed when the Postgres replay did not run
  Given a data-architecture run whose Pod PostgreSQL replay fails, is unavailable, or whose toolchain has no executable migration path
  When the family result is assembled
  Then the drift check is `not_computed` with a non-empty reason and the family is not reported clean
Verify: `tests/clean_code_data_architecture.rs::data_architecture_drift_is_not_computed_without_replay` — proves CC-U7-03

## Dependencies

- Shared `changed` option on `AnalyzeSpec` (introduced by U4) and the `applied` manifest option in `AnalyzeSpec.data_architecture`. U8 consumes the family's result.

## Out of scope

- Connecting to any live database or reading applied-migration state from a running system; inputs are the repository, the base revision and the caller's manifest.
- Writing or generating migrations; findings carry hints only.
- Migration replay for ecosystems without an executable migration path (reported `not_computed`).
- Schema parity between two codebases (existing `parity_schema` job, unchanged).

## Definition of ready

- [ ] **Independent** — adds a variant to `src/domain.rs` and a family module dispatched from `src/runner/analysis.rs`; replay code is additive in `src/runner/postgres.rs`; `src/parity_schema.rs` is read-only.
- [ ] **Negotiable** — the rule set and honesty rule are fixed; rule ids, naming conventions and allow-marker handling are settled at delivery.
- [ ] **Valuable** — closes the data-architecture gap, the aspect neither Rust nor the Python services measured.
- [ ] **Estimable** — baseline `main@cd1941f`; schema primitives, Postgres helper and dispatch are cited.
- [ ] **Small** — one issue, one branch, one PR; one analysis family plus additive replay code.
- [ ] **Testable** — every scenario names a test target in `tests/clean_code_data_architecture.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U7-01` — schema/migration findings | to fill at delivery (`tests/clean_code_data_architecture.rs::data_architecture_rules_report_schema_findings`) |
| `CC-U7-02` — checksum change and destructive migration | to fill at delivery (`tests/clean_code_data_architecture.rs::data_architecture_flags_checksum_change_and_destructive_migration`) |
| `CC-U7-03` — drift not computed without replay | to fill at delivery (`tests/clean_code_data_architecture.rs::data_architecture_drift_is_not_computed_without_replay`) |
| `CC-U7-04` — rules without inputs not computed | to fill at delivery (`tests/clean_code_data_architecture.rs::data_architecture_rules_without_inputs_are_not_computed`) |
| `CC-U7-05` — allow marker and missing manifest | to fill at delivery (`tests/clean_code_data_architecture.rs::data_architecture_allow_marker_and_missing_manifest`) |
