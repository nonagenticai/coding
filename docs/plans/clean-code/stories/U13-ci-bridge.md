# U13 — CI bridge and fast-gate recipes

## Goal

A repository's fast gates run inside its dev container from declared recipes as structured, advisory results (`coding.gate_run/1`) that never claim CI green; GitHub CI stays the verdict through existing gateway and `ci_wait` operations, with a deterministic failure summary (failing check, first failing step, bounded log excerpt) and an evidence record per SHA/PR — storing no workflow state.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (adds gate recipes and failure summarisation over existing CI reads) |
| Benefits | enabling — gives the session a fast feedback loop while CI remains the merge verdict (ARCHITECTURE.md §8.5) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.5, §9 | main@cd1941f |
| Code | `src/ci_wait.rs` bounded CI wait job; `src/github_gateway.rs:213-235` Actions/workflow ops | main@cd1941f |
| Code | `src/github_gateway.rs:206,255` `pulls_checks`/`commits_checks` three-valued verdict | main@cd1941f |
| Code | `src/action_catalog/*` job/gateway actions | main@cd1941f |
| Test | `tests/dev_env.rs::fast_gate_recipe_returns_structured_result` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Workflows can be dispatched and runs/logs/reruns/cancels read (`src/github_gateway.rs:213-235`); `ci_wait` polls checks/runs to a terminal state; `pulls_checks`/`commits_checks` give a three-valued verdict. There is no repo-declared fast-gate recipe, no structured gate result and no failure-summary shaping function.

## User story

As a Claude session iterating on a change, I want fast repository gates runnable in my dev container and CI facts read back as the verdict, so that I get quick feedback without mistaking it for CI and without polling loops.

## Parts and acceptance criteria

### P1 — fast-gate recipes and results

The dev-env spec (`gates.fast[]`, ≤ 16 `{name, argv, cwd?, timeout?}`) runs in the dev container; `coding.gate_run/1` reports `{name, argv, exit_code, signal, duration_ms, output_tail, truncated, fast: true}` with check status `pass | fail | error`; recipes are bounded and validated with the spec.

@verify=CC-U13-01
Scenario: a fast-gate recipe runs in the dev container and returns a structured result
  Given a dev-environment spec with a fast gate `{name: "unit", argv: ["bash", "scripts/ci/fast.sh"]}`
  When the caller runs the fast gates
  Then the result lists the gate with exit code, signal, duration, bounded output tail and `fast: true`
Verify: `tests/dev_env.rs::fast_gate_recipe_returns_structured_result` — proves CC-U13-01

@verify=CC-U13-02
Scenario: a fast gate is advisory and never reports CI green
  Given a fast gate that exits 0
  When the caller runs it and reads the result
  Then the result status is `pass` with `fast: true` and no CI verdict field; a CI verdict is present only when it comes from GitHub checks
Verify: `tests/dev_env.rs::fast_gate_is_advisory_not_ci_verdict` — proves CC-U13-02

### P2 — CI dispatch, read and bounded wait

Workflow dispatch, run/job read, log read, rerun/cancel reuse the gateway; `ci_wait` performs one bounded wait and returns a terminal verdict; a missing check is never `passed`; evidence carries `{repo, head_sha, branch, pr?, run_id?, check_verdict, waited_ms}`.

@verify=CC-U13-03
Scenario: dispatch then bounded read returns a terminal CI verdict
  Given an allowlisted repository and a branch with a dispatched workflow (stubbed GitHub)
  When the caller dispatches the workflow and runs one bounded `ci_wait`
  Then the wait returns a terminal state with the check verdict and the evidence record names the head SHA and waited time
Verify: `tests/ci_bridge.rs::dispatch_and_bounded_ci_wait_returns_terminal_verdict` — proves CC-U13-03

@verify=CC-U13-04
Scenario: a missing check is never reported as passed
  Given a commit with no check runs
  When the caller reads the verdict
  Then the verdict is `pending`/`absent`, never `passed`
Verify: `tests/ci_bridge.rs::missing_check_is_never_passed` — proves CC-U13-04

### P3 — failure summary

A deterministic shaping function over a run's jobs/steps and logs names the failing check, the first failing step and a bounded log excerpt (≤ 16 KiB) with no log text treated as instructions; the summary is returned with the CI evidence.

@verify=CC-U13-05
Scenario: a failing CI run maps to the first real error excerpt
  Given a failed Actions run with two failing jobs and a log archive
  When the failure summary is derived
  Then it names the failing checks and first failing step and returns a log excerpt bounded to 16 KiB, with no content from the log executed
Verify: `tests/ci_bridge.rs::failure_summary_names_first_error_bounded` — proves CC-U13-05

### P4 — scripts that shell out to `gh`

A repository script that invokes `gh` is not runnable in the dev container (no `gh`, no credential); the equivalent facts are available through gateway ops. Running such a script fails in the container with `gh: not found`, not by injecting a token.

@verify=CC-U13-06
Scenario: a gh-invoking script fails in the container and its facts come from the gateway
  Given a script that calls `gh api repos/.../check-runs`
  When the caller runs it in the dev container and then reads the same fact through `actions_runs_get`
  Then the script exits non-zero with `gh` not found and no token in the environment, and the gateway op returns the fact
Verify: `tests/dev_env.rs::gh_script_not_runnable_facts_via_gateway` — proves CC-U13-06

## Dependencies

- U9 (spec with gates), U10 (container to run gates), U12 (check annotations, workflow jobs/artifacts).

## Out of scope

- Replacing GitHub CI or moving repo gate definitions out of repository CI files.
- Server-side polling loops; `ci_wait` remains one bounded wait.
- Storing CI state, runs, verdicts or gate histories (evidence is returned inline; existing job rows carry job output only).
- A `gh` shim or `gh` credentials in the dev container.

## Definition of ready

- [ ] **Independent** — adds gate recipes and shaping functions; the existing `ci_wait` job and gateway ops keep their contracts.
- [ ] **Negotiable** — result fields and excerpt bound are fixed; exact error names are settled at delivery.
- [ ] **Valuable** — gives a fast feedback loop without spending the repo's tight CI budget (ARCHITECTURE.md §6).
- [ ] **Estimable** — baseline `main@cd1941f`; `ci_wait`, gateway Actions ops and check verdict paths are cited.
- [ ] **Small** — one issue, one branch, one PR; recipe runner, failure summary and evidence shaping.
- [ ] **Testable** — every scenario names a test target in `tests/dev_env.rs` or `tests/ci_bridge.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U13-01` — fast gate recipe structured result | to fill at delivery (`tests/dev_env.rs::fast_gate_recipe_returns_structured_result`) |
| `CC-U13-02` — fast gate advisory, not CI verdict | to fill at delivery (`tests/dev_env.rs::fast_gate_is_advisory_not_ci_verdict`) |
| `CC-U13-03` — dispatch + bounded wait terminal verdict | to fill at delivery (`tests/ci_bridge.rs::dispatch_and_bounded_ci_wait_returns_terminal_verdict`) |
| `CC-U13-04` — missing check never passed | to fill at delivery (`tests/ci_bridge.rs::missing_check_is_never_passed`) |
| `CC-U13-05` — failure summary bounded | to fill at delivery (`tests/ci_bridge.rs::failure_summary_names_first_error_bounded`) |
| `CC-U13-06` — gh script not runnable; facts via gateway | to fill at delivery (`tests/dev_env.rs::gh_script_not_runnable_facts_via_gateway`) |
