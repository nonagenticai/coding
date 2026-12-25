# U9 — dev-environment definition and resolution

## Goal

Every workspace can resolve one closed, bounded dev-environment spec (`coding.dev_env_spec/1`): from a repository-declared `.coding/dev-env.json` manifest, else from a caller-supplied definition (conveyor or Claude session), else from ecosystem detection — with provenance recorded, image digests pinned (or a Containerfile built and cached by content hash), and invalid or over-cap input refused before any Pod exists.

## Programme

| Field | Value |
|---|---|
| Tranche | none (coding repository is not part of a conveyor tranche) |
| Brief | none (design pack `docs/plans/clean-code/` is the brief) |
| ADM phase/plateau | none (adds a dev-environment spec next to the existing job sandbox) |
| Benefits | enabling — lets a session run any repository's own toolchain through coding alone, replacing local bash (ARCHITECTURE.md §8.1) |

## References

| Kind | Reference | Resolves at |
|---|---|---|
| Design | `docs/plans/clean-code/ARCHITECTURE.md` §8.1, §9 | main@cd1941f |
| Code | `src/sandbox.rs:33-114` runner image and capability flags | main@cd1941f |
| Code | `src/runner/mod.rs:1332` per-profile plans; `src/routes/workspaces.rs:260` workspace create | main@cd1941f |
| Code | `src/action_catalog/*` catalog-generated MCP/CLI tools | main@cd1941f |
| Prior art | archived Python `nonagenticai/coding-containers` `src/core/toolchain.py` toolchain profiles | historical, not in this repo |
| Test | `tests/dev_env.rs::dev_env_manifest_resolves_and_records_provenance` | to create |

## Baseline

- Code: `main@cd1941fc6e1002e3d089e88ad5eeccffd138f063`, measured 2026-12-24.
- The runner image is fixed by `CODING_RUNNER_IMAGE` (`src/sandbox.rs:34`); there is no repository manifest, no caller-supplied toolchain definition and no dev-environment record. The archived Python service resolved fixed `python`/`python+rust` profiles plus caller hints.

## User story

As a Claude session or conveyor working a repository through coding alone, I want the workspace to resolve a repository-declared or caller-supplied dev-environment spec, so that the session's commands run with the repository's own toolchain instead of a single fixed runner image.

## Parts and acceptance criteria

### P1 — repository manifest resolution

A closed `.coding/dev-env.json` manifest in the workspace tree (≤ 32 KiB, `deny_unknown_fields`) resolves to a spec with image digest, optional Containerfile build, toolchains, setup commands, services, non-secret env, ports, resources and workdir; the record carries `provenance: "repository"` and the manifest path/hash.

@verify=CC-U9-01
Scenario: a repository manifest resolves to a recorded dev-environment spec
  Given a repository with `.coding/dev-env.json` naming an allowlisted image digest and two setup commands
  When a caller resolves the dev environment for a workspace at that revision
  Then the resolved spec is returned and recorded with provenance `repository`, the manifest hash and the pinned image digest
Verify: `tests/dev_env.rs::dev_env_manifest_resolves_and_records_provenance` — proves CC-U9-01

@verify=CC-U9-02
Scenario: a Containerfile build is content-addressed and cached
  Given a manifest whose `build.containerfile` points to a repository Containerfile and an allowlisted base image
  When the dev environment is resolved for the same content twice
  Then the first resolution builds and records an image digest and the second reuses the cached digest without rebuilding
Verify: `tests/dev_env.rs::dev_env_containerfile_build_is_cached_by_content_digest` — proves CC-U9-02

### P2 — caller-supplied definition and ecosystem fallback

When the repository has no manifest, a caller-supplied spec object is accepted (conveyor or Claude session) with `provenance: "caller"`; when the repository manifest exists, a caller override requires `override: true` and a reason. When neither is present, ecosystem detection from root markers selects the matching built-in profile; an unmatched repository returns a typed `dev_env_not_defined` (400).

@verify=CC-U9-03
Scenario: a caller-supplied definition is used when the repository has none
  Given a repository without `.coding/dev-env.json` and a caller-supplied spec naming an allowlisted image digest
  When the dev environment is resolved with that caller definition
  Then the resolved spec is that definition with provenance `caller` and the request is accepted
Verify: `tests/dev_env.rs::dev_env_caller_definition_used_without_repository_manifest` — proves CC-U9-03

@verify=CC-U9-04
Scenario: ecosystem detection selects a profile and refuses unknown stacks
  Given one repository with `pyproject.toml` and `uv.lock` and one repository with no recognized root marker
  When each dev environment is resolved with no manifest and no caller definition
  Then the Python repository resolves the detected Python profile with provenance `detected`, and the unknown repository returns a typed 400 `dev_env_not_defined`
Verify: `tests/dev_env.rs::dev_env_detection_selects_profile_and_refuses_unknown` — proves CC-U9-04

@verify=CC-U9-05
Scenario: a repository manifest cannot be silently overridden without a reason
  Given a repository with a valid manifest and a caller definition for the same workspace
  When the caller resolves without `override: true` and then with `override: true` and a reason
  Then the first request returns a typed 400 `dev_env_override_required`, and the second records provenance `caller` with the reason
Verify: `tests/dev_env.rs::dev_env_override_requires_flag_and_reason` — proves CC-U9-05

### P3 — validation and bounds

Malformed JSON, unknown fields, over-cap values (setup commands, services, env entries, ports, resources), an image outside the registry allowlist, an escaping path, a port outside 1024–65535 or equal to 8000, and secret-shaped env names are typed 400s before any builder Pod or dev container exists.

@verify=CC-U9-06
Scenario: invalid and over-cap manifests are refused before any Pod
  Given manifests with an unknown field, 21 setup commands, a port 8000 and an env name matching a secret pattern
  When each dev environment is resolved
  Then each request is refused with a typed 400 naming the offending field, and no builder Pod or dev container is created
Verify: `tests/dev_env.rs::dev_env_invalid_and_over_cap_refused_before_pod` — proves CC-U9-06

@verify=CC-U9-07
Scenario: an unallowlisted image is refused
  Given a manifest naming an image from a registry not on the allowlist
  When the dev environment is resolved
  Then the request returns a typed 400 `dev_env_image_not_allowed` and no image is pulled or built
Verify: `tests/dev_env.rs::dev_env_unallowlisted_image_refused` — proves CC-U9-07

### P4 — catalog surface and provenance

The dev-environment actions are exposed in the action catalog (MCP/CLI generated tools) and the resolved spec reports provenance, manifest hash, image digest and any override reason in `workspace_dev_envs`.

@verify=CC-U9-08
Scenario: the catalog exposes dev-environment actions with bounded fields
  Given the action catalog built from `src/action_catalog/`
  When a caller reads the dev-env action descriptors
  Then the resolve/open actions declare the bounded `image`, `setup`, `services`, `env`, `resources`, `workdir` fields and the `override`/`reason` pair
Verify: `tests/action_catalog_fixes.rs::dev_env_catalog_declares_bounded_fields` — proves CC-U9-08

## Dependencies

- None. U10–U11 depend on the resolved spec.

## Out of scope

- Starting or running the container (U10, U11); gate recipes (U13).
- Arbitrary images from a tenant's private registry without an allowlist entry (an allowlist entry with a secret-backed pull is a later change).
- Storing workflow state or per-session environment identity.

## Definition of ready

- [ ] **Independent** — adds a dev-env spec module and catalog entries; no existing route contract changes.
- [ ] **Negotiable** — the spec fields are fixed; exact error strings and default resource numbers are settled at delivery.
- [ ] **Valuable** — gives any repository its own toolchain inside coding, removing the single-image limit (`src/sandbox.rs:34`).
- [ ] **Estimable** — baseline `main@cd1941f`; spec, validation rules and validation limits are defined in ARCHITECTURE.md §8.1.
- [ ] **Small** — one issue, one branch, one PR; one closed spec type, resolution order and validation.
- [ ] **Testable** — each scenario names a Rust test target in `tests/dev_env.rs` or `tests/action_catalog_fixes.rs`.

## Definition of done

| Scenario (`@verify`) | Evidence |
|---|---|
| `CC-U9-01` — repository manifest resolves and records provenance | to fill at delivery (`tests/dev_env.rs::dev_env_manifest_resolves_and_records_provenance`) |
| `CC-U9-02` — Containerfile build is content-addressed and cached | to fill at delivery (`tests/dev_env.rs::dev_env_containerfile_build_is_cached_by_content_digest`) |
| `CC-U9-03` — caller-supplied definition when repository has none | to fill at delivery (`tests/dev_env.rs::dev_env_caller_definition_used_without_repository_manifest`) |
| `CC-U9-04` — detection selects profile and refuses unknown stacks | to fill at delivery (`tests/dev_env.rs::dev_env_detection_selects_profile_and_refuses_unknown`) |
| `CC-U9-05` — override requires flag and reason | to fill at delivery (`tests/dev_env.rs::dev_env_override_requires_flag_and_reason`) |
| `CC-U9-06` — invalid and over-cap manifests refused before Pod | to fill at delivery (`tests/dev_env.rs::dev_env_invalid_and_over_cap_refused_before_pod`) |
| `CC-U9-07` — unallowlisted image refused | to fill at delivery (`tests/dev_env.rs::dev_env_unallowlisted_image_refused`) |
| `CC-U9-08` — catalog declares bounded fields | to fill at delivery (`tests/action_catalog_fixes.rs::dev_env_catalog_declares_bounded_fields`) |
