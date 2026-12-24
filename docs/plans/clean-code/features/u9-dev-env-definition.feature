# source: coding docs/plans/clean-code/stories/U9-dev-env-definition.md (issue filed from docs/plans/clean-code/ROADMAP.md)

Feature: dev-environment definition and resolution

  @verify=CC-U9-01
  Scenario: a repository manifest resolves to a recorded dev-environment spec
    Given a repository with `.coding/dev-env.json` naming an allowlisted image digest and two setup commands
    When a caller resolves the dev environment for a workspace at that revision
    Then the resolved spec is returned and recorded with provenance `repository`, the manifest hash and the pinned image digest

  @verify=CC-U9-02
  Scenario: a Containerfile build is content-addressed and cached
    Given a manifest whose `build.containerfile` points to a repository Containerfile and an allowlisted base image
    When the dev environment is resolved for the same content twice
    Then the first resolution builds and records an image digest and the second reuses the cached digest without rebuilding

  @verify=CC-U9-03
  Scenario: a caller-supplied definition is used when the repository has none
    Given a repository without `.coding/dev-env.json` and a caller-supplied spec naming an allowlisted image digest
    When the dev environment is resolved with that caller definition
    Then the resolved spec is that definition with provenance `caller` and the request is accepted

  @verify=CC-U9-04
  Scenario: ecosystem detection selects a profile and refuses unknown stacks
    Given one repository with `pyproject.toml` and `uv.lock` and one repository with no recognized root marker
    When each dev environment is resolved with no manifest and no caller definition
    Then the Python repository resolves the detected Python profile with provenance `detected`, and the unknown repository returns a typed 400 `dev_env_not_defined`

  @verify=CC-U9-05
  Scenario: a repository manifest cannot be silently overridden without a reason
    Given a repository with a valid manifest and a caller definition for the same workspace
    When the caller resolves without `override: true` and then with `override: true` and a reason
    Then the first request returns a typed 400 `dev_env_override_required`, and the second records provenance `caller` with the reason

  @verify=CC-U9-06
  Scenario: invalid and over-cap manifests are refused before any Pod
    Given manifests with an unknown field, 21 setup commands, a port 8000 and an env name matching a secret pattern
    When each dev environment is resolved
    Then each request is refused with a typed 400 naming the offending field, and no builder Pod or dev container is created

  @verify=CC-U9-07
  Scenario: an unallowlisted image is refused
    Given a manifest naming an image from a registry not on the allowlist
    When the dev environment is resolved
    Then the request returns a typed 400 `dev_env_image_not_allowed` and no image is pulled or built

  @verify=CC-U9-08
  Scenario: the catalog exposes dev-environment actions with bounded fields
    Given the action catalog built from `src/action_catalog/`
    When a caller reads the dev-env action descriptors
    Then the resolve/open actions declare the bounded `image`, `setup`, `services`, `env`, `resources`, `workdir` fields and the `override`/`reason` pair
