# source: coding docs/plans/clean-code/stories/U7-data-architecture-family.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: data architecture analysis family

  @verify=CC-U7-01
  Scenario: schema and migration rules produce file-and-line findings
    Given a fixture migration set with an unindexed foreign key, an orphan table referenced by no model and a numbering gap, and a fixture model source declaring the other tables
    When the `data_architecture` family runs
    Then findings are returned for the unindexed FK, the orphan table and the migration gap with their migration file and line

  @verify=CC-U7-04
  Scenario: rules without an input are not computed, never clean
    Given a fixture repository with migrations but no parseable model source, and a second request with neither migrations nor models
    When the `data_architecture` family runs
    Then the orphan-table rule is `not_computed` with a non-empty reason in the first case, all schema rules are `not_computed` in the second, and neither family result is reported clean

  @verify=CC-U7-02
  Scenario: a changed migration checksum and a destructive migration are flagged
    Given a fixture migration whose content differs from its `applied` manifest checksum, and a second migration dropping a column without an allow marker
    When the family runs
    Then findings `migration_changed_after_base` and `destructive_migration` are returned with file and line

  @verify=CC-U7-05
  Scenario: the allow marker exempts a destructive statement and missing immutability inputs abstain
    Given a migration dropping a column with the `-- coding: allow-destructive` marker, and a run with neither `applied` nor `changed.base_revision`
    When the family runs
    Then the marked migration yields no `destructive_migration` finding, and the immutability check is `not_computed` with a non-empty reason

  @verify=CC-U7-03
  Scenario: schema drift is not computed when the Postgres replay did not run
    Given a data-architecture run whose Pod PostgreSQL replay fails, is unavailable, or whose toolchain has no executable migration path
    When the family result is assembled
    Then the drift check is `not_computed` with a non-empty reason and the family is not reported clean
