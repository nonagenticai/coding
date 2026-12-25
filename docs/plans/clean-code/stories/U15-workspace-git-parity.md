# U15 — workspace git parity

## Goal

Workspace git gains the operations a lane actually needs: merge a fetched base branch (fast-forward or merge commit), rebase onto a fetched base (or GitHub update-branch), a bounded conflict report with conflict markers materialised for edit ops plus `continue`/`abort`, commits with author/committer and explicit trailers including `Signed-off-by`, typed non-fast-forward and protected-branch push refusals with recovery, and workspace branch delete — all without a network credential in the dev container.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (extends the existing workspace git state machine) |
| Benefits | enabling — replaces the git CLI merge/rebase/conflict workflow a session runs on a branch today (ARCHITECTURE.md §8.6) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.6, §8.2 | main@cd1941f |
| Code | `src/routes/git.rs:68,98,130,161,192,227,270` status/diff/commit/restore/branch/push/fetch | main@cd1941f |
| Code | `src/git/state.rs:111,130,155` branch/push/fetch requests; `src/git/remote.rs:183,398` fetch/push | main@cd1941f |
| Code | `src/workspace_git.rs:88,174` repository tree fetch; `src/github_gateway.rs:180-203` PR ops (no update-branch op today) | main@cd1941f |
| Test | `tests/workspace_git_merge.rs::merge_base_fast_forward_and_merge_commit` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Workspace git supports status, diff, commit, restore, branch, push and fetch (`src/routes/git.rs:68-270`; `src/git/state.rs:111-155`). There is no merge/rebase, no conflict report, no continue/abort, no explicit author/committer/trailers and no workspace branch delete; a non-fast-forward push returns a generic conflict.

## User story

As a Claude session working a branch through coding alone, I want merge, rebase, conflict resolution and sign-off commits as workspace git operations, so that I can keep a lane current and push without a local git CLI.

## Parts and acceptance criteria

### P1 — merge base into branch

A fetched base branch or commit can be merged into the workspace branch: fast-forward when possible, else a merge commit with author/committer and message. The workspace revision advances with the merged tree; the merge result names the strategy and parents.

@verify=CC-U15-01
Scenario: merging a moved base fast-forwards or creates a merge commit
  Given a workspace branch at base commit A and a fetched base at commit B that does not conflict
  When the caller merges the base into the workspace branch
  Then the result is a fast-forward when A is an ancestor of B, otherwise a two-parent merge commit, and the workspace revision contains the merged tree
Verify: `tests/workspace_git_merge.rs::merge_base_fast_forward_and_merge_commit` — proves CC-U15-01

### P2 — conflict report with markers and continue/abort

When a merge or rebase conflicts, the operation stops with a report of conflicting paths and hunks (bounded); the workspace tree is materialised with conflict markers visible to edit/read ops; `continue` completes the operation with the resolved files and `abort` restores the pre-merge tree; conflicts are never auto-resolved.

@verify=CC-U15-02
Scenario: a conflicting merge reports paths and hunks and supports continue and abort
  Given a branch and base that both changed the same line of one file
  When the caller starts a merge, resolves the file with edit ops and continues; then repeats and aborts
  Then the first merge stops with the conflicting path and hunk, continue produces a merge commit with the resolution, and abort restores the pre-merge tree with the merge state cleared
Verify: `tests/workspace_git_merge.rs::conflicting_merge_report_continue_abort` — proves CC-U15-02

### P3 — rebase or update-branch; non-fast-forward and protected push recoveries

A workspace branch can be rebased onto a fetched base (or updated through GitHub's update-branch op when pushed); a push of a non-fast-forward or protected/default branch is refused with a typed code naming the recovery (fetch + merge/rebase then push); fetch records the remote base for the branch.

@verify=CC-U15-03
Scenario: rebase onto a fetched base succeeds and non-fast-forward push is refused with recovery
  Given a workspace branch behind a fetched base and a stale remote branch head
  When the caller rebases onto the base and pushes, and separately pushes a branch whose remote moved
  Then the first push succeeds with linear history, and the stale push returns a typed non-fast-forward refusal naming fetch + merge/rebase as the recovery
Verify: `tests/workspace_git_merge.rs::rebase_and_non_fast_forward_recovery` — proves CC-U15-03

@verify=CC-U15-04
Scenario: a protected or default branch push is refused
  Given a workspace branch named `main`
  When the caller pushes it
  Then the push returns the typed protected-branch refusal and GitHub is not called
Verify: `tests/workspace_git_merge.rs::protected_branch_push_refused` — proves CC-U15-04

### P4 — signed-off commits and branch management

Commit accepts optional `author`, `committer` and explicit `trailers` including `Signed-off-by:` and records them in the commit object (visible in `git log` in the dev container after sync); workspace branches can be deleted; restore remains the revision restore.

@verify=CC-U15-05
Scenario: a committed workspace change carries its sign-off trailer and a branch can be deleted
  Given a workspace change and a commit request with a `Signed-off-by` trailer
  When the caller commits, reads the commit and deletes a second branch
  Then the commit message ends with the trailer, the deleted branch is absent from the branch list, and the dev container checkout shows the same log after sync
Verify: `tests/workspace_git_merge.rs::commit_trailers_and_branch_delete` — proves CC-U15-05

## Dependencies

- U10 for the dev container checkout and history materialisation; U12 for GitHub update-branch/tags (optional path).

## Out of scope

- Auto-resolving conflicts or choosing sides; interactive rebase; cherry-pick; submodules.
- Signing commits with a private key inside coding (trailers only; the claude-fleet hooks enforce DCO policy later).
- Force-push to default/protected branches; rewriting remote history.
- Storing lane or PR workflow state in coding.

## Definition of ready

- [ ] **Independent** — extends workspace git routes/state; existing status/diff/commit/restore/branch/push/fetch behaviour is preserved.
- [ ] **Negotiable** — operation names and conflict-report field names are settled at delivery; semantics and typed refusals are fixed.
- [ ] **Valuable** — closes the gap between the git CLI lane workflow and the coding-only session (ARCHITECTURE.md §8.6).
- [ ] **Estimable** — baseline `main@cd1941f`; git routes, request structs and remote push/fetch are cited.
- [ ] **Small** — one issue, one branch, one PR; git operations over the existing workspace git machinery.
- [ ] **Testable** — every scenario names a test target in `tests/workspace_git_merge.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U15-01` — merge fast-forward or merge commit | to fill at delivery (`tests/workspace_git_merge.rs::merge_base_fast_forward_and_merge_commit`) |
| `CC-U15-02` — conflict report, continue and abort | to fill at delivery (`tests/workspace_git_merge.rs::conflicting_merge_report_continue_abort`) |
| `CC-U15-03` — rebase and non-FF recovery | to fill at delivery (`tests/workspace_git_merge.rs::rebase_and_non_fast_forward_recovery`) |
| `CC-U15-04` — protected branch push refused | to fill at delivery (`tests/workspace_git_merge.rs::protected_branch_push_refused`) |
| `CC-U15-05` — commit trailers and branch delete | to fill at delivery (`tests/workspace_git_merge.rs::commit_trailers_and_branch_delete`) |
