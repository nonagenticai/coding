# U10 — workspace-bound persistent dev container

## Goal

A workspace gets one persistent dev container bound to its workspace and resolved dev-environment spec: `open`/`status`/`close`/`reopen` stay alive across MCP calls (24 h idle / 7 days maximum, torn down with the workspace), hold a real git checkout with base history (git CLI works offline; no credential in the Pod), sync changed files back into workspace revisions with `expected_revision` and read-only-root protection, and run as a non-root Restricted-PSS/kata sandbox with rootless Docker/buildkit, package egress and no credentials.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (evolves the ephemeral session sandbox into a workspace-bound dev container) |
| Benefits | enabling — the session works like a developer shell on a repository through coding alone (ARCHITECTURE.md §8.2) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.2, §9 | main@cd1941f |
| Code | `src/routes/sessions.rs:386-652`, `src/sessions/runtime.rs:343,660,749,1146`, `src/sessions/model.rs:12-35` | main@cd1941f |
| Code | `src/sandbox.rs:33-114` (Pod spec, capability flags); `src/workspace_git.rs:88,174` repo tarball fetch | main@cd1941f |
| Code | `src/routes/workspaces.rs:260` workspace create; `src/git/remote.rs:183,398` fetch/push | main@cd1941f |
| Test | `tests/dev_env.rs::dev_container_open_binds_workspace_and_persists` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- Sessions are ephemeral (TTL 30 s–1 h, `src/sessions/model.rs:12-17`), pinned to a workspace snapshot, run the fixed runner image with an allowlisted argv and expose loopback services only (`src/routes/sessions.rs:386-652`). There is no persistent container, no repo image, no git history in the sandbox and no sync that returns changed files as a revision.

## User story

As a Claude session working a repository through coding alone, I want a persistent dev container bound to my workspace with a real git checkout and controlled sync, so that test loops, services and repo scripts keep their state across calls and the workspace stays the single source of truth.

## Parts and acceptance criteria

### P1 — lifecycle bound to the workspace

`POST /api/dev-envs/open` creates or reuses the workspace's container from the resolved spec (U9) at the current revision; `/status` reports state, image digest, pod reference and remaining idle/max time; `/close` tears down; `/reopen` reconstructs from the workspace tree and spec and reports that in-memory state was lost. One active container per workspace.

@verify=CC-U10-01
Scenario: open binds the workspace revision and persists across calls
  Given a workspace with a resolved dev-environment spec at revision 3
  When the caller opens the dev environment and then reads its status in a later call
  Then the container is running with the workspace at revision 3 and the status reports state, image digest and timestamps
Verify: `tests/dev_env.rs::dev_container_open_binds_workspace_and_persists` — proves CC-U10-01

@verify=CC-U10-02
Scenario: close, workspace delete and idle reaping tear the container down
  Given a running dev container for a workspace
  When the caller closes it, or the workspace is deleted, or the idle reaper reaches the idle bound
  Then the Pod is removed, state becomes closed/reaped, and a later open reconstructs from the workspace tree and reports lost in-memory state
Verify: `tests/dev_env.rs::dev_container_close_delete_and_reap_teardown` — proves CC-U10-02

### P2 — sync with the workspace

`POST /api/dev-envs/sync` returns changed/added/deleted files in the existing gzip+base64 transport and can apply them as a workspace revision with `expected_revision`; a stale revision refuses 409; read-only roots are never returned or applied; workspace caps bound the result and truncation/skipped entries are reported.

@verify=CC-U10-03
Scenario: sync returns container edits and applies them as a workspace revision
  Given a running dev container whose checkout has a modified file and a new file
  When the caller syncs with the current `expected_revision` and applies
  Then the response lists the modified and new files and the workspace advances by one revision containing both
Verify: `tests/dev_env.rs::dev_container_sync_returns_and_applies_changes` — proves CC-U10-03

@verify=CC-U10-04
Scenario: sync refuses a stale workspace revision and protects read-only roots
  Given a running dev container and a workspace whose revision moved after open, with a protected read-only root
  When the caller syncs with the old `expected_revision`, and a file under the read-only root was touched in the container
  Then the stale sync returns 409 `revision_conflict` without writing, and the read-only-root file is excluded from every sync result
Verify: `tests/dev_env.rs::dev_container_sync_guards_revision_and_read_only_roots` — proves CC-U10-04

### P3 — real git checkout without credentials

The checkout is a real git repository whose history comes from a bounded bare mirror fetched server-side with the tenant App token: `git log`, `git diff` and `git merge-base origin/main` work in the container; no GitHub token, App key or cloud credential exists in the Pod; `git fetch`/push results go through coding routes, not container credentials.

@verify=CC-U10-05
Scenario: git history works in the checkout and no credential exists in the Pod
  Given a running dev container for a repository with base branch `main`
  When a command runs `git log -1`, `git diff` and `git merge-base HEAD origin/main` in the checkout, and the Pod spec is inspected
  Then the git commands succeed against the base history, and the Pod spec and environment contain no GitHub token, App key or cloud credential
Verify: `tests/dev_env.rs::dev_container_git_history_and_no_credentials_in_pod` — proves CC-U10-05

### P4 — sandbox, resources and tenancy

The container runs non-root with a read-only root, a bounded writable volume and no host mounts or Kubernetes API access; rootless Docker/buildkit is available; outbound package egress follows the deployment proxy; resource requests/limits follow the resolved spec within deployment ceilings; a Pod that cannot start is a retryable infrastructure error; a foreign tenant cannot see or open the dev environment.

@verify=CC-U10-06
Scenario: the container is non-root, isolated and refuses over-ceiling resources
  Given a resolved spec requesting more memory than the deployment ceiling, and one within the ceiling
  When each open is attempted
  Then the over-ceiling request returns a typed 422 with no Pod created, and the accepted container's Pod is non-root with no host mounts and no Kubernetes API access
Verify: `tests/dev_env.rs::dev_container_sandbox_and_resource_ceiling` — proves CC-U10-06

@verify=CC-U10-07
Scenario: a foreign tenant cannot open or read another tenant's dev environment
  Given a dev environment owned by tenant A
  When tenant B opens, reads status or syncs that dev environment id
  Then every request returns 404 and no container state is revealed
Verify: `tests/dev_env.rs::dev_container_is_tenant_scoped` — proves CC-U10-07

## Dependencies

- U9 (resolved spec). U11 and U13 depend on this container.

## Out of scope

- Running commands and services (U11); gate recipes (U13); fast-gate results (U13).
- A `gh` CLI shim or any credential inside the Pod; cluster/deploy access.
- Keeping container filesystem state across reap; the workspace tree and git history are authoritative.

## Definition of ready

- [ ] **Independent** — adds a dev-env resource and Pod builder alongside the session routes; existing session routes keep their contract.
- [ ] **Negotiable** — lifecycle semantics are fixed; default idle/max values and response field names are settled at delivery.
- [ ] **Valuable** — removes the ≤ 1 h ephemeral limit and the no-shell restriction for repo work (`src/sessions/model.rs:12-17`, `src/runner/command.rs:49`).
- [ ] **Estimable** — baseline `main@cd1941f`; session runtime, Pod spec builder and git fetch paths are cited.
- [ ] **Small** — one issue, one branch, one PR; one dev-container lifecycle, sync and checkout materialisation.
- [ ] **Testable** — every scenario names a test target in `tests/dev_env.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U10-01` — open binds and persists | to fill at delivery (`tests/dev_env.rs::dev_container_open_binds_workspace_and_persists`) |
| `CC-U10-02` — close/delete/reap teardown | to fill at delivery (`tests/dev_env.rs::dev_container_close_delete_and_reap_teardown`) |
| `CC-U10-03` — sync returns and applies changes | to fill at delivery (`tests/dev_env.rs::dev_container_sync_returns_and_applies_changes`) |
| `CC-U10-04` — stale revision refused, read-only roots protected | to fill at delivery (`tests/dev_env.rs::dev_container_sync_guards_revision_and_read_only_roots`) |
| `CC-U10-05` — git history works, no credentials in Pod | to fill at delivery (`tests/dev_env.rs::dev_container_git_history_and_no_credentials_in_pod`) |
| `CC-U10-06` — non-root sandbox, resource ceiling | to fill at delivery (`tests/dev_env.rs::dev_container_sandbox_and_resource_ceiling`) |
| `CC-U10-07` — tenant-scoped | to fill at delivery (`tests/dev_env.rs::dev_container_is_tenant_scoped`) |
