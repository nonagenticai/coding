# coding — runbook

## Deploy

Flux owns `gitops-production/clusters/strato/services/coding/`.

- **Control plane**: `ghcr.io/nonagenticai/coding`, pinned in the Deployment and moved by the
  `flux-system:coding` ImagePolicy. Built and pushed by `ci-public.yml` on `main`.
- **Runner**: `ghcr.io/nonagenticai/coding-runner`, built by `runner-image.yml` when `src/**` or
  `rust-toolchain.toml` changes. It is **not** image-automated: the digest is pinned in the
  worker's `CODING_RUNNER_IMAGE` and must be bumped in the same gitops commit as any new
  `CODING_RUNNER_*` capability flag.

A runner capability is rolled out in one commit: new digest + the flag that enables it. Setting
the flag against an old digest is refused at job create (`sandbox_not_configured`), before a Pod.

## Environment

| variable | process | meaning |
|---|---|---|
| `DATABASE_URL`, `BIND_ADDR` | api, worker | required; no default port |
| `DATABASE_MIGRATE_URL` | api | direct connection for migrations (session advisory lock) |
| `CODING_DEFAULT_TENANT` | api | tenant for clients that send no header |
| `CODING_API_URL` | worker | where the worker reports |
| `CODING_WORKER_CONCURRENCY` | worker | default 4, max 8 (bounded by the kata quota) |
| `CODING_RUNS_NAMESPACE` | worker | where job Pods are created (`coding-runs`) |
| `CODING_RUNNER_IMAGE` | worker | the pinned runner digest |
| `CODING_RUNNER_PROFILES` | worker | e.g. `rust,python` |
| `CODING_RUNNER_MULTI_SOURCE` | worker | `1` enables `input.sources` |
| `CODING_KATA_RUNTIME_CLASS` | worker | `coding-kata` |
| `CODING_KATA_RUNTIME_CLASS_LARGE` | worker | RuntimeClass for `build`/`test`/`check`/`lint`, whose VM boots at its tier's memory (`coding-kata-large`). Unset → falls back to `CODING_KATA_RUNTIME_CLASS` |
| `CODING_RUNS_PULL_SECRET` | worker | image pull secret name, when the registry needs one |
| `CODING_GITHUB_APP_ID`, `CODING_GITHUB_APP_INSTALLATION_ID`, `CODING_GITHUB_APP_PRIVATE_KEY_PATH` | worker | App identity for private clones |
| `CODING_GITHUB_API_BASE` | worker | optional; GitHub Enterprise API base |
| `CODING_SCCACHE_BUCKET` | worker | unset/empty disables the compilation cache |
| `CODING_SCCACHE_ENDPOINT` | worker | **required** with a bucket; the S3 endpoint (this repo is public, so no default address is compiled in) |
| `CODING_SCCACHE_KEY_PREFIX` | worker | base prefix, default `coding/`; a job writes `<base>git/` or `<base>uploads/` |
| `CODING_SCCACHE_WRITE_REPOS` | worker | comma-separated repo URLs that use the trusted `git/` namespace; everything else uses `uploads/` |
| `CODING_JOB_SPEC` | runner | the one-job spec; set by the worker, never by a caller |

## Verify a deployment

```bash
kubectl -n coding get deploy,pods
kubectl -n coding get deploy coding-worker -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value}{"\n"}{end}'
kubectl -n coding port-forward deploy/coding 8687:8687   # then: curl -s localhost:8687/health
```

Read the values back; a flag in git is not a flag in the Pod. After a Flux merge, confirm the
Kustomization's `lastAppliedRevision` names a commit your merge is an ancestor of.

## Debug a job

1. `GET /api/jobs/{id}` — state, summary, checks; `GET /api/jobs/{id}/events` — the timeline.
2. `kubectl -n coding-runs get pods` — one Pod per running job; `kubectl -n coding-runs logs -f <pod>`.
3. The Pod's last line is the result. Missing result + exit 0 = `runner_failed` (a bug, not a pass).

### Run a parity job by hand

Two private fixtures carry a root `openapi.json` (`conveyor-coding/py2rs-fixture-svc` and its Rust
port `py2rs-fixture-svc-rs`), so a real comparison needs no upload:

```bash
curl -sS -X POST "$CODING_URL/api/jobs" -H "Authorization: Bearer $CODING_TOKEN" \
  -H 'Content-Type: application/json' -d '{
  "kind": "parity_openapi",
  "timeout_seconds": 300,
  "input": {
    "sources": [
      {"name": "target",   "profile": "rust",   "source": {"kind": "git", "url": "https://github.com/conveyor-coding/py2rs-fixture-svc-rs", "ref": "main"}},
      {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://github.com/conveyor-coding/py2rs-fixture-svc",    "ref": "main"}}
    ],
    "parity": {"target": "target", "routes": [{"method": "GET", "path": "/api/jobs"}]}
  }}'
```

Poll `POST /api/jobs/status` with `{"id": "…"}`; the result's `parity.counts` and
`parity.routes[].differences` are the computed answer, and `checks[]` carries the verdict. Omit
`parity.routes` for the union form. A `parity.error` on a route is a named document problem (an
external `$ref`, a malformed node), not infrastructure.

### Failure classes

| signal | meaning |
|---|---|
| 400 / 422 `invalid_job_input` | the closed contract refused the body; read the message |
| `sandbox_not_configured` | the job needs a runner capability whose flag is off |
| `unsupported` (exit 2) | the tree lacks the marker its profile needs (`Cargo.toml` / `pyproject.toml`) |
| exit 3 | a throwaway PostgreSQL/Redis died or never started — infrastructure, not the code |
| `runner_failed` | the Pod ended without a result line |
| `timeout` / status `timed_out` | the job's `timeout_seconds` (default 900) expired; the Pod is reaped |
| status `unsupported` | the runner has no plan for this kind or tree (scan/analyze name why); nothing ran |
| status `failed` | a check failed, or a scanner could not produce a readable report |

## Security scanning (scan / analyze)

`POST /api/jobs` with `kind: scan` runs betterleaks (secrets) and a dependency audit chosen by the
tree's manifest (cargo-audit for `Cargo.lock`, pip-audit for Python). `kind: analyze` runs clippy
for a Rust tree and ruff's flake8-bandit rules for a Python one. Findings are on
`result.checks[].findings`; a green job means the scanner ran, not that the tree is clean.

The capabilities are flags on the worker and are raised only with the image that carries them:
`CODING_RUNNER_SCAN`, `CODING_RUNNER_ANALYZE`, `CODING_RUNNER_OPTIONS` (the `skip_doc_tests`
option). The runner image bakes betterleaks 1.10.1, cargo-audit 0.22.2, ruff 0.17.6 and
pip-audit 2.10.1, all pinned; the fleet betterleaks config is vendored at
`/opt/betterleaks/fleet.toml`.

**`coding-security` is not deployed, by design.** The service was retired on 2026-11-18 by
gitops commit `e4dfe96659` (PR #5340, R11), which deleted the Python coding fleet including it;
its own `ci.yml` has no deploy job. Reinstating it needs a namespace, a VirtualService, an
ImagePolicy and the workspace/container model its routes assume (`CodingWorkspacesClient`), which
this service's git-tree jobs do not provide. The scan/analyze kinds above do not depend on it.

## Compilation cache (sccache)

A run Pod has only an `emptyDir`, so without a cache every job recompiles its dependencies. The
runner image carries sccache; the worker switches it on when `CODING_SCCACHE_BUCKET` is set.

- **Two namespaces in one bucket.** A job whose every source is a git repository on
  `CODING_SCCACHE_WRITE_REPOS` writes `<base>git/`; everything else — the commit gate's uploaded
  working tree included — writes `<base>uploads/`. Each is a separate MinIO identity confined to its
  own subtree, so an upload cannot write an object a trusted build reads.
- **The credential is an OPTIONAL `secretKeyRef`.** A missing Secret, an unreachable bucket or an
  image without the binary all leave the build uncached; a cache failure is never a failed check.
- **Verify it actually cached.** The result carries `cache {hits, misses, errors}` when sccache
  answered, and the Pod log prints `sccache hits=… misses=… errors=…`. ⛔ Never take the job's exit
  code as evidence: sccache logs a cache error and compiles anyway, so a broken cache looks exactly
  like a green job that got slower.
- **Cold vs warm** is measured on the same commit: the first run after a prefix is empty is cold,
  the next two are warm, and the median of the warm runs is the number that matters to a
  pre-commit gate.

## Local gate (before a push)

`rbuild --gate` mirrors this repository's own `.github/workflows/ci-public.yml`: fmt, clippy,
nextest, doctests and `cargo audit`, with a throwaway PostgreSQL 18 + Redis on m1 (the gate
asserts the host's majors match the workflow's `PG_IMAGE` / `REDIS_IMAGE`). Use it:

```bash
rbuild --gate
```

A workflow step rbuild cannot mirror (a CI-only tool or fixture install) fails the gate with the
step named; `RBUILD_GATE_SKIP_UNMIRRORED=<substring[,substring]>` is the explicit escape. The
public workflow's own command is the test guard — there is no `require_tests` input to apply.

The per-step form still works when you want one stage:

```bash
ALLOW_LOCAL_RUST=1 cargo fmt --all -- --check      # format locally; rbuild -- fmt would format m1's copy
rbuild -- clippy --all-targets -- -D warnings
rbuild -- test --locked                             # PG18 + Redis started by the harness
rbuild -- audit
```

Preconditions: >10 GB free on m1 and a reachable Redis. Long runs: `--detach`, `--status`, `--logs`.

## Images and secrets

- Control-plane image: `ci-public.yml`'s image job (build, `--version`, OpenAPI smoke, push).
- Runner image: `runner-image.yml`; it also smoke-tests the toolchains and the throwaway
  PostgreSQL/Redis inside the image.
- GitHub App credentials: SOPS secret `coding-github-app` in ns `coding`
  (`github_app_id`, `github_app_installation_id`, `github_app_private_key`).
