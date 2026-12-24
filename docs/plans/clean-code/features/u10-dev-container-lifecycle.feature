# source: coding docs/plans/clean-code/stories/U10-dev-container-lifecycle.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: workspace-bound persistent dev container

  @verify=CC-U10-01
  Scenario: open binds the workspace revision and persists across calls
    Given a workspace with a resolved dev-environment spec at revision 3
    When the caller opens the dev environment and then reads its status in a later call
    Then the container is running with the workspace at revision 3 and the status reports state, image digest and timestamps

  @verify=CC-U10-02
  Scenario: close, workspace delete and idle reaping tear the container down
    Given a running dev container for a workspace
    When the caller closes it, or the workspace is deleted, or the idle reaper reaches the idle bound
    Then the Pod is removed, state becomes closed/reaped, and a later open reconstructs from the workspace tree and reports lost in-memory state

  @verify=CC-U10-03
  Scenario: sync returns container edits and applies them as a workspace revision
    Given a running dev container whose checkout has a modified file and a new file
    When the caller syncs with the current `expected_revision` and applies
    Then the response lists the modified and new files and the workspace advances by one revision containing both

  @verify=CC-U10-04
  Scenario: sync refuses a stale workspace revision and protects read-only roots
    Given a running dev container and a workspace whose revision moved after open, with a protected read-only root
    When the caller syncs with the old `expected_revision`, and a file under the read-only root was touched in the container
    Then the stale sync returns 409 `revision_conflict` without writing, and the read-only-root file is excluded from every sync result

  @verify=CC-U10-05
  Scenario: git history works in the checkout and no credential exists in the Pod
    Given a running dev container for a repository with base branch `main`
    When a command runs `git log -1`, `git diff` and `git merge-base HEAD origin/main` in the checkout, and the Pod spec is inspected
    Then the git commands succeed against the base history, and the Pod spec and environment contain no GitHub token, App key or cloud credential

  @verify=CC-U10-06
  Scenario: the container is non-root, isolated and refuses over-ceiling resources
    Given a resolved spec requesting more memory than the deployment ceiling, and one within the ceiling
    When each open is attempted
    Then the over-ceiling request returns a typed 422 with no Pod created, and the accepted container's Pod is non-root with no host mounts and no Kubernetes API access

  @verify=CC-U10-07
  Scenario: a foreign tenant cannot open or read another tenant's dev environment
    Given a dev environment owned by tenant A
    When tenant B opens, reads status or syncs that dev environment id
    Then every request returns 404 and no container state is revealed
