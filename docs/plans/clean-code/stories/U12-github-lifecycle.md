# U12 — GitHub issue/PR lifecycle completion

## Goal

Extend the closed GitHub gateway from 48 ops to the full issue/PR conversation a session needs without `gh`: review lists, review comments and review threads with resolved state, replies and resolve/unresolve, reviewer requests, PR assignees and labels, draft toggle, auto-merge enable/disable, merge-queue enqueue/dequeue, merge-state read, update branch, close/reopen, check-run annotations, workflow run jobs/steps and bounded artifacts, releases/tags and read-only rulesets/branch protection — all read/write/admin classified, tenant-allowlisted, bounded and audited.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (extends the existing closed GitHub gateway op set) |
| Benefits | enabling — lets a session run the GitHub side of a change through coding instead of `gh` (ARCHITECTURE.md §8.4) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.4, §9 | main@cd1941f |
| Code | `src/github_gateway.rs:115` closed `GithubOp`; `:263` `ALL_OPS: [GithubOp; 48]`; `:546` request | main@cd1941f |
| Code | `src/routes/github.rs:30,46` gateway route | main@cd1941f |
| Code | `src/allowlist.rs:57-70` source/output/admin allowlists | main@cd1941f |
| Code | `src/action_catalog/gateway.rs` catalog-generated gateway tools | main@cd1941f |
| Test | `tests/github_gateway.rs::review_threads_are_listed_with_resolved_state` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- The gateway offers 48 closed ops (`src/github_gateway.rs:115,263`): issues/labels/assignees/milestones, branches incl. `branches_claim`, commits/compare/file changes, PR create/get/files/list/commits/update/review-submit/comment/checks/merge/mark-ready, Actions runs/logs/rerun/cancel, workflows list/dispatch/enable/disable, repos/tree/contents/code-search/checks. Review list/thread reads and resolution, reviewer requests, auto-merge and merge-queue controls, update-branch, close/reopen PR, check annotations, artifacts, releases/tags and ruleset reads are absent.

## User story

As a Claude session working a GitHub issue or pull request through coding alone, I want the full issue/PR review and merge-control lifecycle exposed as typed gateway operations, so that I never need `gh` and every write obeys the repository allowlists and audit.

## Parts and acceptance criteria

### P1 — review threads and comments

The gateway lists reviews, review comments and review threads for a PR with file/line and resolved state; replies to a review comment or thread; resolves and unresolves a thread. Bodies are bounded; logins/numbers validated; reads need the source allowlist and writes the output allowlist.

@verify=CC-U12-01
Scenario: review threads are listed with their resolved state
  Given a pull request with one resolved and one unresolved review thread
  When a caller lists the PR's review threads
  Then both threads are returned with their review comments, file/line anchors and `resolved` true/false respectively
Verify: `tests/github_gateway.rs::review_threads_are_listed_with_resolved_state` — proves CC-U12-01

@verify=CC-U12-02
Scenario: a review comment is replied to and its thread resolved and unresolved
  Given an unresolved review thread on a pull request
  When the caller replies to the thread, resolves it, and later unresolves it
  Then each operation returns the updated thread state as read back from GitHub
Verify: `tests/github_gateway.rs::review_thread_reply_resolve_unresolve_round_trip` — proves CC-U12-02

### P2 — PR metadata and draft state

PR reviewers can be requested/re-requested; assignees and labels can be added/removed on a PR number; a PR can be converted to draft and marked ready (mark-ready exists); each write returns the read-back state.

@verify=CC-U12-03
Scenario: reviewers, assignees, labels and draft state are set on a pull request
  Given an open pull request
  When the caller requests a reviewer, adds an assignee and a label, converts to draft and marks it ready
  Then each response reflects the changed state and an invalid login or label is a typed 400 before any GitHub call
Verify: `tests/github_gateway.rs::pr_metadata_and_draft_toggle` — proves CC-U12-03

### P3 — merge controls, update branch and closure

Auto-merge can be enabled (with allowed method) and disabled; the merge queue can be enqueued and dequeued; merge state/mergeability is readable; the branch can be updated from its base (merge or rebase); a PR can be closed/reopened and an issue reopened. Coding does not decide merges; merge writes stay on the admin allowlist and preserve existing `pulls_merge`.

@verify=CC-U12-04
Scenario: auto-merge and the merge queue can be armed and disarmed
  Given an open pull request in a repository that allows auto-merge and a repository with a merge queue
  When the caller enables auto-merge and then disables it, and enqueues and dequeues the queue
  Then each operation returns GitHub's resulting state and the audit records the outcome; a repository without auto-merge returns a typed error without a silent success
Verify: `tests/github_gateway.rs::auto_merge_and_queue_arm_disarm` — proves CC-U12-04

@verify=CC-U12-05
Scenario: update branch and close/reopen work without merging
  Given an open pull request whose base moved
  When the caller updates the branch, closes the PR and reopens it
  Then the branch update result names the new head, the PR state reads closed then open, and no merge occurred
Verify: `tests/github_gateway.rs::update_branch_and_close_reopen` — proves CC-U12-05

### P4 — CI details, releases and rules

Check-run annotations can be listed for a check-run or commit; Actions run jobs and step details are readable; workflow artifacts can be listed and downloaded bounded; tags/releases can be listed and created; rulesets and branch protection are readable (required checks, required approvals, allowed merge methods, auto-merge enabled). Existing 48 ops keep their behaviour.

@verify=CC-U12-06
Scenario: check annotations, workflow jobs and artifacts are readable bounded
  Given a failing check run, an Actions run and a workflow artifact
  When the caller lists the check annotations, reads the run's jobs/steps and downloads the artifact
  Then the annotations carry file/line/message, the step details identify the failing step, and the artifact download is byte-capped with `truncated` when clipped
Verify: `tests/github_gateway.rs::checks_jobs_artifacts_reads_bounded` — proves CC-U12-06

@verify=CC-U12-07
Scenario: releases/tags and ruleset reads are classified and allowlist-checked
  Given an allowlisted repository with a tag, a release and an active ruleset
  When the caller lists and creates a tag/release and reads the ruleset and branch protection
  Then the release/tag write returns the read-back release, the ruleset read returns required checks and approvals, and a repository outside the allowlist is refused with a typed error before any GitHub call
Verify: `tests/github_gateway.rs::releases_and_ruleset_reads` — proves CC-U12-07

## Dependencies

- None for the new ops. U13 uses annotations/logs/checks; U15 uses update-branch; U14 scopes every op by tenant.

## Out of scope

- Coding-made merge/approval decisions, labels or workflow policy (repo rules and humans decide; claude-fleet hooks enforce later).
- Renaming/replacing the existing 48 ops; changing their response shapes.
- Webhook management, organisation/user administration, repository settings writes.
- Downloading unbounded artifacts or log archives; artifacts are capped and report truncation.

## Definition of ready

- [ ] **Independent** — extends the closed `GithubOp` enum and route; existing 48 op tests stay unchanged.
- [ ] **Negotiable** — op names and payload fields are settled at delivery; the op set and semantics are fixed.
- [ ] **Valuable** — removes the `gh` CLI dependency for review threads, auto-merge/merge queue, update-branch and closure.
- [ ] **Estimable** — baseline `main@cd1941f`; gateway enum, route and allowlist paths are cited.
- [ ] **Small** — one issue, one branch, one PR; gateway ops only, no new resources.
- [ ] **Testable** — every scenario names a test target in `tests/github_gateway.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U12-01` — review threads with resolved state | to fill at delivery (`tests/github_gateway.rs::review_threads_are_listed_with_resolved_state`) |
| `CC-U12-02` — reply/resolve/unresolve round trip | to fill at delivery (`tests/github_gateway.rs::review_thread_reply_resolve_unresolve_round_trip`) |
| `CC-U12-03` — reviewers/assignees/labels/draft | to fill at delivery (`tests/github_gateway.rs::pr_metadata_and_draft_toggle`) |
| `CC-U12-04` — auto-merge and queue arm/disarm | to fill at delivery (`tests/github_gateway.rs::auto_merge_and_queue_arm_disarm`) |
| `CC-U12-05` — update branch and close/reopen | to fill at delivery (`tests/github_gateway.rs::update_branch_and_close_reopen`) |
| `CC-U12-06` — annotations/jobs/artifacts bounded | to fill at delivery (`tests/github_gateway.rs::checks_jobs_artifacts_reads_bounded`) |
| `CC-U12-07` — releases/tags and ruleset reads | to fill at delivery (`tests/github_gateway.rs::releases_and_ruleset_reads`) |
