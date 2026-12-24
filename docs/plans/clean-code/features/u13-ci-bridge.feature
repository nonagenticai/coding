# source: coding docs/plans/clean-code/stories/U13-ci-bridge.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: CI bridge and fast-gate recipes

  @verify=CC-U13-01
  Scenario: a fast-gate recipe runs in the dev container and returns a structured result
    Given a dev-environment spec with a fast gate `{name: "unit", argv: ["bash", "scripts/ci/fast.sh"]}`
    When the caller runs the fast gates
    Then the result lists the gate with exit code, signal, duration, bounded output tail and `fast: true`

  @verify=CC-U13-02
  Scenario: a fast gate is advisory and never reports CI green
    Given a fast gate that exits 0
    When the caller runs it and reads the result
    Then the result status is `pass` with `fast: true` and no CI verdict field; a CI verdict is present only when it comes from GitHub checks

  @verify=CC-U13-03
  Scenario: dispatch then bounded read returns a terminal CI verdict
    Given an allowlisted repository and a branch with a dispatched workflow (stubbed GitHub)
    When the caller dispatches the workflow and runs one bounded `ci_wait`
    Then the wait returns a terminal state with the check verdict and the evidence record names the head SHA and waited time

  @verify=CC-U13-04
  Scenario: a missing check is never reported as passed
    Given a commit with no check runs
    When the caller reads the verdict
    Then the verdict is `pending`/`absent`, never `passed`

  @verify=CC-U13-05
  Scenario: a failing CI run maps to the first real error excerpt
    Given a failed Actions run with two failing jobs and a log archive
    When the failure summary is derived
    Then it names the failing checks and first failing step and returns a log excerpt bounded to 16 KiB, with no content from the log executed

  @verify=CC-U13-06
  Scenario: a gh-invoking script fails in the container and its facts come from the gateway
    Given a script that calls `gh api repos/.../check-runs`
    When the caller runs it in the dev container and then reads the same fact through `actions_runs_get`
    Then the script exits non-zero with `gh` not found and no token in the environment, and the gateway op returns the fact
