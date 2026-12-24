# U14 — per-tenant GitHub App and private-repo access

## Goal

One multi-tenant coding deployment serves any tenant's private GitHub repositories: each tenant configures its own GitHub App installation and source/output/admin/create-org allowlists; App selection is per tenant and owner; installation tokens are minted and cached service-side and never returned or placed in a Pod; missing installations or unallowlisted repositories fail closed with typed errors; workspaces, dev environments, jobs, mirrors and containers stay tenant-isolated and access outcomes are audited.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (tenant-scopes GitHub identity and repository allowlists) |
| Benefits | enabling — lets future conveyor tenants work their own private repositories through coding (ARCHITECTURE.md §8.7) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.7, §9 | main@cd1941f |
| Code | `src/github_app.rs:31-54,208,233,485,503` App config, selection and installation tokens | main@cd1941f |
| Code | `src/allowlist.rs:57-70` env allowlists (`CODING_SOURCE_REPOS`, `CODING_OUTPUT_REPOS`, `CODING_GITHUB_ADMIN_REPOS`) | main@cd1941f |
| Code | `src/tenant.rs` trusted `X-Tenant-Id`; `src/routes/github.rs:30,46` gateway | main@cd1941f |
| Test | `tests/tenant_github.rs::tenant_app_imports_private_repo` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- GitHub identity is deployment-level: a primary App, a public App routed by `CODING_GITHUB_PUBLIC_APP_OWNERS`, or a user token (`src/github_app.rs:31-54,233-258`). Repository allowlists are process environment variables (`src/allowlist.rs:57-70`). There is no tenant-scoped App configuration, allowlist storage or installation-token resolution, and no audit record of tenant-scoped GitHub access.

## User story

As a tenant of the multi-tenant coding deployment, I want my own GitHub App installation and allowlists to control which repositories coding can read and write, so that any of my private repositories can be worked on through coding without sharing credentials with another tenant.

## Parts and acceptance criteria

### P1 — tenant App configuration and allowlists

A tenant-scoped store holds `{tenant_id, app_id, installation_id, private_key_ref, state}` and allowlists `source_repos`, `output_repos`, `admin_repos`, `create_orgs`; the legacy deployment env config becomes the `default` tenant's rows for compatibility. Configuration is validated (ids numeric, key reference resolvable, state active/disabled) and secrets are never returned.

@verify=CC-U14-01
Scenario: tenant App configuration and allowlists are stored and read back without secrets
  Given a tenant configuring an App installation and source/output allowlists
  When the configuration is saved and read through the API
  Then the app id, installation id, key reference and state are returned with the allowlists, and no private key material appears in the response or logs
Verify: `tests/tenant_github.rs::tenant_app_config_round_trip_without_secret` — proves CC-U14-01

### P2 — private repository flows

A private repository on the tenant's App installation and allowlist imports into a workspace, reads tree/file, fetches, pushes and opens PRs using the tenant App; tokens are minted service-side, cached with expiry, and never appear in a response or Pod spec.

@verify=CC-U14-02
Scenario: a tenant's private repository works through import, push and PR
  Given tenant A with an App installed on a private repository and the repository on its output allowlist
  When tenant A imports the repository, pushes a branch and opens a pull request
  Then all three succeed with tenant A's installation token minted service-side, and no token string appears in any response or Pod spec
Verify: `tests/tenant_github.rs::tenant_app_imports_private_repo` — proves CC-U14-02

### P3 — fail closed

A missing or disabled installation, a repository not installed on the App, or a repository outside the tenant allowlist is refused with a typed error (`github_app_not_installed`, `source_repo_not_allowed`, `output_repo_not_allowed`, etc.) before any GitHub call; coding never falls back to another tenant's App, another installation or the legacy default App.

@verify=CC-U14-03
Scenario: missing installation or unallowlisted repository fails closed without fallback
  Given tenant B with no App installation and tenant A with an installation on a private repository
  When tenant B imports tenant A's repository and when tenant A imports a repository outside its allowlist
  Then both return typed 403 errors before any GitHub call, and no token is minted for tenant B or for the unallowlisted repo
Verify: `tests/tenant_github.rs::missing_installation_and_unallowlisted_fail_closed` — proves CC-U14-03

### P4 — tenant isolation and audit

Foreign-tenant workspaces, dev environments, jobs, mirrors and containers are invisible (404); dev containers cannot reach other tenants' Pods or cluster services; every gateway call records tenant, op, repo and outcome (no payload secrets); cross-tenant attempts are denied and audited.

@verify=CC-U14-04
Scenario: tenant A's repository, dev environment and jobs are invisible to tenant B and access is audited
  Given tenant A with an imported repository, a dev environment and a running job
  When tenant B asks for those ids and for tenant A's repository through the gateway
  Then every request is 404/403, no state is revealed, and the audit record names tenant B, the op and the denied repository
Verify: `tests/tenant_github.rs::tenant_isolation_and_audit` — proves CC-U14-04

## Dependencies

- None for configuration and token selection; U12 ops are scoped by the same resolver; U10 uses tenant-scoped image/allowlist rules.

## Out of scope

- OAuth login flows for tenants, billing/quota management, organisation administration writes.
- Storing plaintext private keys or tokens in the database or logs.
- Cross-tenant shared repository mirrors or caches.
- Changing the existing `default`-tenant behaviour for already-configured deployments.

## Definition of ready

- [ ] **Independent** — adds tenant-scoped GitHub config/allowlist store and resolver; existing env allowlists keep working as the default tenant.
- [ ] **Negotiable** — storage shape and error names are settled at delivery; fail-closed behaviour and token handling are fixed.
- [ ] **Valuable** — makes coding usable by future conveyor tenants with their own private repos (ARCHITECTURE.md §8.7).
- [ ] **Estimable** — baseline `main@cd1941f`; App selection, allowlist and tenant paths are cited.
- [ ] **Small** — one issue, one branch, one PR; tenant config, resolver, allowlists and audit.
- [ ] **Testable** — every scenario names a test target in `tests/tenant_github.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U14-01` — config/allowlists without secrets | to fill at delivery (`tests/tenant_github.rs::tenant_app_config_round_trip_without_secret`) |
| `CC-U14-02` — private repo import/push/PR | to fill at delivery (`tests/tenant_github.rs::tenant_app_imports_private_repo`) |
| `CC-U14-03` — fail closed, no fallback | to fill at delivery (`tests/tenant_github.rs::missing_installation_and_unallowlisted_fail_closed`) |
| `CC-U14-04` — tenant isolation and audit | to fill at delivery (`tests/tenant_github.rs::tenant_isolation_and_audit`) |
