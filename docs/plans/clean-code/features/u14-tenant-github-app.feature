# source: coding docs/plans/clean-code/stories/U14-tenant-github-app.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: per-tenant GitHub App and private-repo access

  @verify=CC-U14-01
  Scenario: tenant App configuration and allowlists are stored and read back without secrets
    Given a tenant configuring an App installation and source/output allowlists
    When the configuration is saved and read through the API
    Then the app id, installation id, key reference and state are returned with the allowlists, and no private key material appears in the response or logs

  @verify=CC-U14-02
  Scenario: a tenant's private repository works through import, push and PR
    Given tenant A with an App installed on a private repository and the repository on its output allowlist
    When tenant A imports the repository, pushes a branch and opens a pull request
    Then all three succeed with tenant A's installation token minted service-side, and no token string appears in any response or Pod spec

  @verify=CC-U14-03
  Scenario: missing installation or unallowlisted repository fails closed without fallback
    Given tenant B with no App installation and tenant A with an installation on a private repository
    When tenant B imports tenant A's repository and when tenant A imports a repository outside its allowlist
    Then both return typed 403 errors before any GitHub call, and no token is minted for tenant B or for the unallowlisted repo

  @verify=CC-U14-04
  Scenario: tenant A's repository, dev environment and jobs are invisible to tenant B and access is audited
    Given tenant A with an imported repository, a dev environment and a running job
    When tenant B asks for those ids and for tenant A's repository through the gateway
    Then every request is 404/403, no state is revealed, and the audit record names tenant B, the op and the denied repository
