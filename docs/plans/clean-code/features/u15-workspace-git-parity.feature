# source: coding docs/plans/clean-code/stories/U15-workspace-git-parity.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: workspace git parity

  @verify=CC-U15-01
  Scenario: merging a moved base fast-forwards or creates a merge commit
    Given a workspace branch at base commit A and a fetched base at commit B that does not conflict
    When the caller merges the base into the workspace branch
    Then the result is a fast-forward when A is an ancestor of B, otherwise a two-parent merge commit, and the workspace revision contains the merged tree

  @verify=CC-U15-02
  Scenario: a conflicting merge reports paths and hunks and supports continue and abort
    Given a branch and base that both changed the same line of one file
    When the caller starts a merge, resolves the file with edit ops and continues; then repeats and aborts
    Then the first merge stops with the conflicting path and hunk, continue produces a merge commit with the resolution, and abort restores the pre-merge tree with the merge state cleared

  @verify=CC-U15-03
  Scenario: rebase onto a fetched base succeeds and non-fast-forward push is refused with recovery
    Given a workspace branch behind a fetched base and a stale remote branch head
    When the caller rebases onto the base and pushes, and separately pushes a branch whose remote moved
    Then the first push succeeds with linear history, and the stale push returns a typed non-fast-forward refusal naming fetch + merge/rebase as the recovery

  @verify=CC-U15-04
  Scenario: a protected or default branch push is refused
    Given a workspace branch named `main`
    When the caller pushes it
    Then the push returns the typed protected-branch refusal and GitHub is not called

  @verify=CC-U15-05
  Scenario: a committed workspace change carries its sign-off trailer and a branch can be deleted
    Given a workspace change and a commit request with a `Signed-off-by` trailer
    When the caller commits, reads the commit and deletes a second branch
    Then the commit message ends with the trailer, the deleted branch is absent from the branch list, and the dev container checkout shows the same log after sync
