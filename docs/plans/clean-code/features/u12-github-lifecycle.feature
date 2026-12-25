# source: coding docs/plans/clean-code/stories/U12-github-lifecycle.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: GitHub issue/PR lifecycle completion

  @verify=CC-U12-01
  Scenario: review threads are listed with their resolved state
    Given a pull request with one resolved and one unresolved review thread
    When a caller lists the PR's review threads
    Then both threads are returned with their review comments, file/line anchors and `resolved` true/false respectively

  @verify=CC-U12-02
  Scenario: a review comment is replied to and its thread resolved and unresolved
    Given an unresolved review thread on a pull request
    When the caller replies to the thread, resolves it, and later unresolves it
    Then each operation returns the updated thread state as read back from GitHub

  @verify=CC-U12-03
  Scenario: reviewers, assignees, labels and draft state are set on a pull request
    Given an open pull request
    When the caller requests a reviewer, adds an assignee and a label, converts to draft and marks it ready
    Then each response reflects the changed state and an invalid login or label is a typed 400 before any GitHub call

  @verify=CC-U12-04
  Scenario: auto-merge and the merge queue can be armed and disarmed
    Given an open pull request in a repository that allows auto-merge and a repository with a merge queue
    When the caller enables auto-merge and then disables it, and enqueues and dequeues the queue
    Then each operation returns GitHub's resulting state and the audit records the outcome; a repository without auto-merge returns a typed error without a silent success

  @verify=CC-U12-05
  Scenario: update branch and close/reopen work without merging
    Given an open pull request whose base moved
    When the caller updates the branch, closes the PR and reopens it
    Then the branch update result names the new head, the PR state reads closed then open, and no merge occurred

  @verify=CC-U12-06
  Scenario: check annotations, workflow jobs and artifacts are readable bounded
    Given a failing check run, an Actions run and a workflow artifact
    When the caller lists the check annotations, reads the run's jobs/steps and downloads the artifact
    Then the annotations carry file/line/message, the step details identify the failing step, and the artifact download is byte-capped with `truncated` when clipped

  @verify=CC-U12-07
  Scenario: releases/tags and ruleset reads are classified and allowlist-checked
    Given an allowlisted repository with a tag, a release and an active ruleset
    When the caller lists and creates a tag/release and reads the ruleset and branch protection
    Then the release/tag write returns the read-back release, the ruleset read returns required checks and approvals, and a repository outside the allowlist is refused with a typed error before any GitHub call
