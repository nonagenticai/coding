# coding — runbook

## Deploy

Flux owns `gitops-production/clusters/strato/services/coding/`.

- **Control plane**: `ghcr.io/nonagenticai/coding`, pinned in the Deployment and moved by the
  `flux-system:coding` ImagePolicy. Built and pushed by `ci-public.yml` on `main`.
- **Runner**: `ghcr.io/nonagenticai/coding-runner`, the thin per-merge image (pinned toolchain
  base + the `coding-runner` binary layer), built by `runner-image.yml` when `src/**` changes.
  The digest is moved automatically by the `flux-system:coding-runner` ImagePolicy
  (`^latest$`, `digestReflectionPolicy: Always`) on `CODING_RUNNER_IMAGE` in the `coding` and
  `coding-worker` deployments.
- **Runner base**: `ghcr.io/nonagenticai/coding-runner-base` (postgres:19 + every toolchain and
  scanner, Chromium, ffmpeg and ffprobe; no `coding-runner`), rebuilt only on `images/runner-base/**` or `rust-toolchain.toml`
  changes by `runner-base-image.yml`. Its digest is pinned in `ARG RUNNER_BASE_IMAGE` in both
  `images/runner/Dockerfile` and `images/dev-env/Dockerfile`; the workflow's main-only `pin check`
  fails when a base rebuild is not bumped into both.

A runner capability is rolled out in one commit: new digest + the flag that enables it. Setting
the flag against an old digest is refused at job create (`sandbox_not_configured`), before a Pod.
This applies to every `CODING_RUNNER_*` flag below — never set one against a digest it was not
built for.

The base image reaches job Pods only through the two `ARG RUNNER_BASE_IMAGE` pins. Until they are
bumped, a test that needs a tool the old base lacks fails by itself (conveyor's film and browser
tests name the missing tool); nothing in the worker or the runner depends on the new tools.

**Running jobs during a rollout**: the worker Deployment is replaced, its lease lapses, and the next
worker claims the job again. A started job Pod is adopted when its
`coding.io/spec-fingerprint` matches or is missing, also when `coding.io/runner-image` is an older
image; the adoption is logged. A Pod whose spec differs is replaced and its job starts again, and so
is an outdated Pod that has not started. A worker that is told to stop (SIGTERM) marks the jobs it
still runs, and the next claim of a marked job uses none of its 3 attempts. That holds for 10
shutdowns of one job (`jobs.shutdowns`); each later one uses an attempt, so repeated rollouts cannot
keep a job in the queue for ever. A worker that dies without the signal leaves no mark, so its jobs
do use an attempt. A retryable failure after the mark, such as a source the API could not serve
during the same rollout, uses none either. After the third attempt the job ends as `lease_expired`;
its Pod is deleted first.
A worker older than this rule replaces or adopts by its own rules, so make the first rollout when no
job is running.

**The heavy cap holds across workers.** A heavy job is one whose stored `tier` is `heavy` (see "Tiers"
below). It counts from its claim until it ends or waits for a retry, so a job
whose worker died still counts, before and after its lease lapses, and it is the next heavy job
claimed, which adopts its Pod. Until then only light jobs start. A lapsed job that is cancelled or
out of attempts stays `running` until the reaper has deleted its Pod; while the Kubernetes API does
not answer, it keeps its place. The rollout of this rule has one gap: an older worker does not know
the shared cap and claims by its own slots only. The Deployment is `Recreate` with one replica, so
merge that change only while no job is running.

**Tiers.** Every job gets a tier when it is created, from its kind and input; it is stored on the row
and shown as `tier` on every job read. `POST /api/jobs` takes an optional `tier`: `heavy` promotes a
light job, a lighter tier than the classified one is `400 invalid_job_input`. The table holds for a
worker with a memory floor (below).

| tier | jobs | slots | Pod |
|---|---|---|---|
| `light` | `format`, `lock`, `scan`, `sbom`, `sbom_vulns`, `image_scan`, `dependency_upgrade`, `crate_map`, `contract`; `test`, `lint` and `check` with a profile other than Rust; `command` with such a profile, unless it can compile Rust (below); `analyze` with `scope.path_prefix`, and under the Rust profile only without the `quality` and `hunts` families, because those run clippy over the whole workspace | light | 1 CPU / 2 GiB, `CODING_KATA_RUNTIME_CLASS` |
| `light` | the GitHub calls: `github`, `github_op`, `repo_create`, `repo_tree`, `repo_file` | two of their own, so they never wait for a light Pod | none |
| `heavy` | everything else, also every job with an omitted profile (that is Rust) of the four kinds above, a Rust job limited to some `packages`, and `build` for any profile | general | 4 CPU / 19 GiB, `CODING_KATA_RUNTIME_CLASS_LARGE` |
| `wait` | `ci_wait` | four of its own; it holds no general or light slot | none |

**Without a memory floor the slots claim as before there were tiers.** Only the kinds in the first
half of the `light` rows (`format` to `contract`) and the GitHub calls are light then, and all of them
use the light slot. Every other job, `ci_wait` too, waits for a general slot, counts under the heavy
cap and gets the large Pod. A job classified as light that runs that way shows `tier: heavy` from its
claim on.

**A `command` that can compile Rust is heavy under any profile**: `cargo`, `rustc`, `sqlx prepare`,
`bash`, `make`, `cmake`, `ctest`, `mvn`, `gradle`, `dotnet`, `go generate`, the package scripts of
`npm`, `pnpm` and `bun` (`run`, `test`, `start`, `pnpm build`), and `uv run` of one of these or of
`maturin`. A program that is new on the allowlist is heavy until `job_tier.rs` says otherwise.

What a Python, Node or Java program starts cannot be known when the job is submitted, nor what a
`test` or `lint` job of another profile builds, such as a Python project with a Rust extension. Such a
job stays light. When it does compile Rust it most likely runs out of its 2 GiB, and is then retried
once as a heavy job (`out_of_memory`); submit it with `tier: "heavy"` to avoid the lost attempt.
Rust is otherwise not compiled in a light Pod: the compile verdict of a Rust repository stays its
GitHub-hosted preflight.

**The memory floor of the light lane.** A light Pod starts beside a heavy one, so before it claims
one the worker checks the node that runs the job Pods, and leaves the job queued while either value
is below its floor:

- available node memory (`MemAvailable`), floor 4096 MiB: 2 GiB for the light Pod and 2 GiB for
  everything else on the node;
- free `/dev/shm`, floor 1536 MiB. The memory of a kata VM is a file there, and Linux caps it at half
  of the RAM, so it is full long before the node is. Measured on a 32 GiB node on 2026-12-31: the cap
  is 16,014 MiB, one heavy VM used 14,056 MiB, and with one `format` job beside it 15,348 MiB. One
  light Pod therefore fits beside such a heavy VM and a second one does not.

The values come from node_exporter through a Prometheus server, because the worker may run on another
node: `MemTotal / 2 - Shmem` is the free `/dev/shm`. The worker reads them every 5 s, beside its claim
loop, so a slow server delays nothing. A reading older than 15 s, or a value the server itself got
more than 60 s ago, counts as no reading. For 90 s after a light Pod started no other one starts
beside it, because the metrics do not show it yet. Without a reading light Pods wait and the worker
logs `node memory: no reading`; heavy jobs, `ci_wait` and the GitHub calls go on. It is a check at the
start and not a reservation: a heavy VM that is still growing can fill `/dev/shm` later, and that
looks like exit 255 / `Dead agent` (`runner_infrastructure`), not like `out_of_memory`.

**Turning the lanes on**, in this order:

1. Let the worker reach the Prometheus server (its egress NetworkPolicy), and set
   `CODING_NODE_METRICS_URL` and `CODING_NODE_METRICS_INSTANCE`. This is the switch: from the next
   start of the worker the table above applies, with one light slot. Check `memory_floor` in the
   `worker started` line and `open=true` in the `node memory` line. Until both are set, more than one
   light slot is refused whatever the next setting says.
2. Set `CODING_WORKER_LIGHT_CONCURRENCY=2`, as a separate change.
3. Go to 3 only after a day of measured node memory and `/dev/shm`
   (`node_memory_MemAvailable_bytes`, `node_memory_Shmem_bytes`) with a heavy job running beside the
   light ones.

**`input.upgrade.ecosystem` has no flag, and the two images are published by separate workflows, so
nothing orders their rollout.** The runner image must be live first: a runner built before the field
refuses the whole spec, the job ends with `result.status: "invalid_spec"` and an
``unknown field `ecosystem` `` message, and no file changes. `POST /api/packages/upgrade/in-range`
sends the field only when the caller names an `ecosystem` or the workspace declares more than one, so
an ordinary call for a single-ecosystem workspace works during the window, with the old runner's
behaviour; the other calls fail that way until `CODING_RUNNER_IMAGE` moves. Jobs that omit the field
are unaffected. A new runner with an old API is safe. The worker passes the field through
unread, so its version does not matter, but it is the worker's `CODING_RUNNER_IMAGE` that counts.

**Rollback**: `git revert` of a digest is undone by the ImagePolicy (it always resolves
`latest`). Roll the runner back with `gitops-production/scripts/rollback-image.sh --policy
coding-runner` (suspends the ImageUpdateAutomation, pins the previous thin digest without the
setter, verifies the Pods, resumes). Previous thin digests stay in ghcr (`sha-<7>`,
`main-NNNNNN`). For the base, set `ARG RUNNER_BASE_IMAGE` back to the previous base digest in
both Dockerfiles and merge; both workflows rebuild and Flux rolls.

## Environment

| variable | process | meaning |
|---|---|---|
| `DATABASE_URL`, `BIND_ADDR` | api, worker | required; no default port |
| `CODING_SANDBOX_BIND_ADDR` | api | optional second listener (`host:port`, another port than `BIND_ADDR`) with only the token-checked routes job Pods call (`src/sandbox_listener.rs`); unset serves none |
| `DATABASE_MIGRATE_URL` | api | direct connection for migrations (session advisory lock) |
| `CODING_API_CONTENT_CACHE_MB` | api | memory budget in MiB for workspace file contents the API reuses between calls, per process, keyed by tenant and sha256; default 256, `0` disables it. Keep it well under the container memory limit |
| `CODING_DEFAULT_TENANT` | api | tenant for clients that send no header |
| `CODING_ADMITTED_TENANTS` | api | comma-separated tenant ids the API admits (same tenant-id grammar as `X-Tenant-Id`). Unset admits every valid tenant and logs one startup line saying no admitted-tenant list is configured; present but empty, blank, non-UTF-8 or containing an empty or invalid token admits nobody (`403 tenant_not_admitted`). The resolved tenant (header or `CODING_DEFAULT_TENANT`) is checked before any job or row is created. This trusts the tenant header and does not restrict which callers may set it |
| `CODING_GITHUB_BOOTSTRAP_TENANTS` | api, worker | comma/space-separated tenant ids whose GitHub App/user-token credential and allowlists the startup bootstrap materialises once from the environment (`CODING_GITHUB_*` and `CODING_SOURCE_REPOS`/`CODING_OUTPUT_REPOS`/`CODING_GITHUB_ADMIN_REPOS`/`CODING_CREATE_ORGS`) as `legacy:` rows; unset or empty bootstraps `default` only. List every tenant the deployment serves: the licence edge injects the licence tenant's id as `X-Tenant-Id`, and `CODING_DEFAULT_TENANT` serves headerless in-cluster callers. Existing rows (API-saved or already bootstrapped) are never overwritten; any tenant with no rows still fails closed `github_app_not_installed` |
| `CODING_SOURCE_REPOS` | api, worker | read allowlist for workspace git import, github.com git job sources and `repo_tree`/`repo_file`; `owner/name`, `owner/*`, or `*/*` for any repository the credential can access, comma-separated |
| `CODING_OUTPUT_REPOS` | api, worker | write allowlist for `github_op` delivery; `owner/name`, `owner/*`, or `*/*`, comma-separated |
| `CODING_API_URL` | worker | base URL the worker gives job Pods for the source archive and their uploads. With `CODING_SANDBOX_BIND_ADDR` set, point it at that listener once every API replica serves it |
| `CODING_WORKER_CONCURRENCY` | worker | general slots, for heavy jobs (without the memory floor for any job), oldest first; default 4, max 8 (bounded by the kata quota). It is also the number of heavy jobs that may run at once in all workers together, so give every worker the same value |
| `CODING_WORKER_LIGHT_CONCURRENCY` | worker | slots for light Pods; default 1, max 4. `0` turns them off: the general slots then take those jobs too, in queue order. More than 1 has an effect only with the memory floor configured. Without the floor they take only the kinds that are always light, see "Tiers" |
| `CODING_NODE_METRICS_URL`, `CODING_NODE_METRICS_INSTANCE` | worker | base URL of a Prometheus server, and the node_exporter `instance` label of the node that runs the job Pods; both or neither. They switch the lanes per tier on. Unset: no memory floor, and the slots claim as before there were tiers |
| `CODING_LIGHT_MIN_FREE_MEMORY_MIB`, `CODING_LIGHT_MIN_FREE_SHM_MIB` | worker | no light Pod starts with less available node memory (default 4096) or less free `/dev/shm` (default 1536) |
| `CODING_WORKER_BLOB_CACHE_BYTES` | worker | disk limit of the workspace blob cache, default 251658240 (240 MiB); `0` turns it off. Keep it well under the `/tmp` volume's size limit (going over that limit evicts the Pod): packing also spools one archive of up to 256 MiB there, and `github_op` writes its tree there |
| `CODING_WORKER_BLOB_CACHE_DIR` | worker | directory the cache owns, default `coding-blob-cache` under the temp directory. On an `emptyDir` every new worker Pod starts with an empty cache; a persistent volume keeps it |
| `CODING_WORKER_BLOB_CACHE_MAX_AGE_SECONDS` | worker | how long a cached blob may go unused before it is removed, default 259200 (3 days); this bounds how long source of a deleted workspace stays on the worker's disk. `0` keeps entries until the size limit evicts them |
| `CODING_WORKER_RELAY_BYTES` | worker | memory for packed archives the worker serves through the API instead of storing them in Postgres, default 536870912 (512 MiB); `0` turns the relay off |
| `CODING_RUNS_NAMESPACE` | api, worker | where job and interactive-session Pods are created (`coding-runs`, Restricted PSS); the API needs it (with `CODING_RUNNER_IMAGE`, `CODING_KATA_RUNTIME_CLASS` and `CODING_RUNS_PULL_SECRET`) for the session and dev-env routes |
| `CODING_DEV_NAMESPACE` | api, worker | namespace for workspace dev-container Pods and `dev_env_build` builder Pods (unset falls back to `CODING_RUNS_NAMESPACE`; the deployment sets `coding-dev`). Its PodSecurity profile must allow the `SETUID`/`SETGID` capabilities and `allowPrivilegeEscalation` for the setuid `newuidmap` helper, because a Restricted pod has an empty capability bounding set and cannot create a multi-ID user namespace for rootless Docker/BuildKit; the kata VM remains the isolation boundary, Pods stay non-root with a read-only root, and untrusted job Pods stay Restricted in `coding-runs` |
| `CODING_RUNNER_IMAGE` | api, worker | the pinned runner digest; on the API it is also the built-in dev-env profile image when `CODING_DEV_ENV_IMAGE` is unset |
| `CODING_DEV_ENV_IMAGE` | api | digest-pinned image ecosystem detection resolves to for a repository with no `.coding/dev-env.json`; unset falls back to `CODING_RUNNER_IMAGE`; with neither set detection answers `dev_env_not_defined` instead of naming an image that does not exist |
| `CODING_DEV_ENV_REGISTRIES` | api | comma- or space-separated registry allowlist for dev-env images; unset uses `ghcr.io`, `docker.io`, `index.docker.io`, `registry-1.docker.io`, `public.ecr.aws`, `mcr.microsoft.com`, `quay.io` |
| `CODING_RUNNER_PROFILES` | worker | e.g. `rust,python,js,go,c,java,csharp` (unset means `rust`) |
| `CODING_RUNNER_MULTI_SOURCE` | worker | `1` enables `input.sources` |
| `CODING_RUNNER_SCAN`, `CODING_RUNNER_ANALYZE` | worker | `1` enables the `scan`/`analyze` kinds |
| `CODING_RUNNER_ANALYZE_OPTIONS` | worker | `1` enables the additive analyze request fields (`input.analyze.scope` and `input.analyze.duplication`); off by default, refused pre-Pod as `sandbox_not_configured` (`AnalyzeOptionsNotEnabled`) |
| `CODING_RUNNER_ANALYZE_BLOCKS` | worker | `1` enables AST statement-block duplication (`input.analyze.duplication.granularity` block/both and block thresholds); off by default, refused pre-Pod as `sandbox_not_configured` (`AnalyzeBlocksNotEnabled`) |
| `CODING_RUNNER_OPTIONS` | worker | `1` enables `input.options` |
| `CODING_RUNNER_TEST_FILTER` | worker | `1` enables `input.options.test_filter` (nextest `-E` / pytest `-k`) |
| `CODING_RUNNER_TEST_RUN_OPTIONS` | worker | `1` enables `input.options.no_fail_fast`, `partition` and `test_threads`. Raise it only together with a runner image that has them: an older runner refuses the unknown fields |
| `CODING_RUNNER_BUILD_SELECTION` | api, worker | `1` enables `input.options.packages`, `features` and `test_targets`. Set it on both together, and only with a runner image that has them: an older runner refuses the unknown fields. The API reports its value as `runner_capabilities.build_selection` and, while it is off, refuses such a job at submission with `400 sandbox_not_configured`. With only the API's set, the job waits its turn and then fails with that code; with only the worker's set, nobody can submit one |
| `CODING_RUNNER_CRATE_MAP`, `CODING_RUNNER_DEPENDENCY_UPGRADE`, `CODING_RUNNER_SBOM`, `CODING_RUNNER_IMAGE_SCAN` | worker | each `1` enables its report kind; all off by default |
| `CODING_RUNNER_JS`, `CODING_RUNNER_GO`, `CODING_RUNNER_C`, `CODING_RUNNER_JAVA`, `CODING_RUNNER_CSHARP` | worker | each `1` enables that language toolchain (`js` node/npm/pnpm/bun, `go` go/gofmt, `c` cmake/ctest/make/clang-format, `java` jdk/mvn/gradle/google-java-format, `csharp` dotnet SDK); off by default and the profile must also be listed in `CODING_RUNNER_PROFILES` |
| `CODING_RUNNER_MUTATE` | worker | `1` enables the mutating `format`/`lock` kinds (return changed files inline or via `POST /api/jobs/files`) for every profile including `js`/`go`/`c`; off by default |
| `CODING_RUNNER_COMMAND` | worker | `1` enables the bounded `command` kind (allowlisted argv, no shell, lazy services, optional changed files); off by default |
| `CODING_RUNNER_ROOTS` | worker | `1` enables a named source's `root` subdirectory (multi-project workspaces); off by default |
| `CODING_KATA_RUNTIME_CLASS` | worker | `coding-kata` |
| `CODING_KATA_RUNTIME_CLASS_LARGE` | worker | RuntimeClass for the heavy tier, whose VM boots at its tier's memory (`coding-kata-large`). Unset → falls back to `CODING_KATA_RUNTIME_CLASS` |
| `CODING_RUNNER_CARGO_JOBS` | worker | cargo compile jobs (`CARGO_BUILD_JOBS`) per job, 1..=8; unset = the runner's default of 1. Forwarded to the Pod as an env var; raise only with the compile tier's 16 GiB in mind (two rustc jobs share the VM) |
| `CODING_RUNS_PULL_SECRET` | worker | image pull secret name, when the registry needs one |
| `CODING_GITHUB_APP_ID`, `CODING_GITHUB_APP_INSTALLATION_ID`, `CODING_GITHUB_APP_PRIVATE_KEY_PATH` | api, worker | primary App identity (installed on `nonagenticai`) |
| `CODING_GITHUB_PUBLIC_APP_ID`, `CODING_GITHUB_PUBLIC_APP_INSTALLATION_ID`, `CODING_GITHUB_PUBLIC_APP_PRIVATE_KEY_PATH` | api, worker | public App identity for sandbox-org repositories (installed on `conveyor-coding` with `administration: write`); all three set together |
| `CODING_GITHUB_PUBLIC_APP_OWNERS` | api, worker | comma/space-separated repository owners routed to the public App (e.g. `conveyor-coding`); all other owners keep the primary App |
| `CODING_GITHUB_USER_TOKEN_FILE` | api, worker | a user-scoped GitHub token (fine-grained or classic PAT) in a mounted file; when set it is preferred for every clone, workspace import, read, gateway call and delivery, so access is exactly the user's repository access; token-only deployments need no App |
| `CODING_GITHUB_USER_TOKEN` | api, worker | the same user token as a direct environment value, used when `CODING_GITHUB_USER_TOKEN_FILE` is unset |
| `CODING_GITHUB_API_BASE` | worker | optional; GitHub Enterprise API base |
| `CODING_GITHUB_TENANT_KEY_ROOT` | api, worker | directory holding per-tenant GitHub App PEM keys as `<root>/<tenant>/<relative path>`; a tenant `private_key_ref` file path must be relative and resolve inside its own tenant directory (canonicalized; `..` and symlinks cannot escape); unset refuses tenant file key references. A tenant `env:` reference may only name `CODING_TENANT_GITHUB_KEY_<HEX>` (uppercase hex of the tenant id bytes); stored tenant rows from the old contract must be re-saved under the root, and the bootstrapped tenants' legacy env view is read-only |
| `CODING_SCCACHE_BUCKET` | worker | unset/empty disables the compilation cache |
| `CODING_SCCACHE_ENDPOINT` | worker | **required** with a bucket; the backend S3 endpoint the cache proxy signs requests for (this repo is public, so no default address is compiled in) |
| `CODING_SCCACHE_KEY_PREFIX` | worker | base prefix, default `coding/`; each job gets a worker-fixed scope under `<base><tenant>/...` |
| `CODING_SCCACHE_WRITE_REPOS` | worker | comma-separated repo URLs allowed to use their protected-default-branch main scope; everything else uses an isolated per-job `uploads/` prefix |
| `CODING_SCCACHE_DEFAULT_BRANCH` | worker | protected default branch name for allowlisted repositories; default `main` |
| `CODING_CACHE_PROXY_STS_ENDPOINT`, `CODING_CACHE_PROXY_STS_ROLE`, `CODING_CACHE_PROXY_STS_ACCESS_KEY`, `CODING_CACHE_PROXY_STS_SECRET_KEY`, `CODING_CACHE_PROXY_STS_REGION` | worker | worker-only parent storage identity and STS endpoint used to mint one short-lived, prefix-scoped storage session per job Pod. Endpoint, role and both parent credentials are required together; region defaults to the cache region. The parent credential comes from a Secret reference in the worker namespace and is never placed in a job Pod. Absent configuration leaves the cache unavailable (job Pods run uncached); partial or invalid configuration is a startup error. `CODING_CACHE_PROXY_SECRET` is no longer used. |
| `CODING_CACHE_PROXY_MAX_OBJECT_BYTES` | worker | maximum buffered/forwarded object size for the proxy; default 64 MiB, ceiling 128 MiB (two concurrent PUT buffers fit the 256 MiB sidecar temp volume) |
| `CODING_CACHE_READY_TIMEOUT_MS` | runner | bounded readiness window for the proxy `/healthz` and cache server start; default 3000 ms, max 10000 ms |
| `CODING_SCCACHE_DISABLED_TENANTS` | worker | comma-separated tenant ids/uuid strings whose job Pods get **no** cache environment, cache Secret reference or dependency-cache offer (see "No-cache job mode"). Unset leaves cache behaviour unchanged; a present but empty, blank, unreadable or malformed value disables the compilation and dependency caches for **every** tenant (fail-safe, never cache-on) and logs a warning at startup |
| `CODING_DEPENDENCY_CACHE_BUCKET` | worker | unset/empty disables the dependency cache; a bucket of its own, never the sccache bucket (see "Dependency cache") |
| `CODING_DEPENDENCY_CACHE_ENDPOINT`, `CODING_DEPENDENCY_CACHE_ACCESS_KEY`, `CODING_DEPENDENCY_CACHE_SECRET_KEY` | worker | **required** with a bucket; the worker-only parent credential stays in the worker, is confined to this bucket, signs the hourly sweep and signs the STS `AssumeRole` requests that mint per-job sessions. STS shares the endpoint's origin. It is never placed in a job Pod |
| `CODING_DEPENDENCY_CACHE_STS_ROLE` | worker | optional non-secret role ARN sent to STS `AssumeRole` for per-job sessions; default `arn:aws:iam::000000000000:role/coding-dependency-cache`. A malformed value leaves the cache configured for its sweep but mints no per-job session, so jobs run uncached |
| `CODING_DEPENDENCY_CACHE_KEY_PREFIX`, `CODING_DEPENDENCY_CACHE_REGION` | worker | defaults `deps/` and `us-east-1`; the region signs both S3 and STS requests |
| `CODING_DEPENDENCY_CACHE_MAX_ARCHIVE_BYTES` | worker | largest compressed archive (default 1.5 GiB) |
| `CODING_DEPENDENCY_CACHE_TENANT_MAX_BYTES`, `CODING_DEPENDENCY_CACHE_RETENTION_SECONDS` | worker | hourly clean-up: at most 10 GiB per tenant, nothing older than 14 days |
| `CODING_CREATE_ORGS` | api, worker | organisations a `repo_create` job may create repositories in (never implied by `CODING_OUTPUT_REPOS`); `*` allows any |
| `CODING_WORKSPACE_RETENTION_SECONDS` | worker | age after which an untouched, unreferenced, clean and fully pushed workspace is reaped (default 7 days); workspaces with uncommitted changes, unpushed commits, an open conflict, a running operation, an active ingest or a non-ready state are kept and logged |
| `CODING_RUNNER_LOG_RETENTION_SECONDS` | worker | age after which the content of a job's `runner_log` artifact is deleted (default 30 days). Only logs expire; reading an expired one answers `410 artifact_expired` |
| `CODING_JOB_SPEC` | runner | the one-job spec; set by the worker, never by a caller |
| `CODING_URL`, `CODING_TENANT`, `CODING_TOKEN` | `coding-mcp` | coding API base URL, `X-Tenant-Id` (default `local`) and optional licence bearer |
| `CODING_MCP_JOURNAL` | `coding-mcp` | append-only journal path for aliases/revisions/job ids/idempotency keys (no repo content or tokens) |
| `CODING_MCP_POLL_MS` | `coding-mcp` | `job_wait`/run-helper poll interval, clamped 10..=5000 ms (default 500) |
| `CODING_MCP_TOOLS` | `coding serve`, `coding-mcp` | default MCP tool surface: `all` (default, 377 tools: 52 fixed + 325 generated), `fixed` (52 fixed tools), or comma-separated `fixed`/action-group tokens (13 groups, incl. `dev_env`); the HTTP header `X-Coding-Mcp-Tools` overrides it per request |

## Verify a deployment

```bash
kubectl -n coding get deploy,pods
kubectl -n coding get deploy coding-worker -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value}{"\n"}{end}'
kubectl -n coding port-forward deploy/coding 8687:8687
# then: curl -s localhost:8687/health
#   -> {"status":"ok","version":"0.1.0","build":"<12-char commit sha>"}
# The same build is on every /mcp response as the `x-coding-build` header
# (`<version> build <stamp>`) and in serverInfo.version.
```

The build stamp comes from `build.rs`: the checkout's short commit sha, or for the image
(`.git` is excluded) the `GIT_SHA` build arg CI passes as `CODING_GIT_SHA`; `unknown` when
neither exists. A deployed Pod whose `build` is not an ancestor of your merge is stale.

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
| `unsupported` (exit 2) | the tree lacks any marker its profile needs (`Cargo.toml` / `pyproject.toml` / `package.json` or `tsconfig.json` / `go.mod` / `CMakeLists.txt` or `Makefile` / `pom.xml`, `build.gradle` or `build.gradle.kts` / a root `.sln` or `.csproj`), or the kind is not applicable (`build` for Python, `lock` for C/C++/Java/C#), or a required linter such as `google-java-format` is absent from the image |
| exit 3 | a throwaway PostgreSQL/Redis died or never started, or a cargo registry/scratch cache failure occurred — infrastructure, not the code (an sccache wrapper failure is retried once without the wrapper and never becomes the verdict) |
| `runner_infrastructure` | the Pod failed with exit 255 (kata shim `Dead agent`), 137 (SIGKILL) or 143 (SIGTERM); retryable, requeued within `max_attempts`; `error.details.pod_status` holds the terminated container's reason/exitCode/startedAt/finishedAt, conditions, node name and pod UID, with `log_tail` |
| `out_of_memory` | a light job, or a process in it, was killed for memory; no verdict about the code. It is retried once, as a heavy job, and never silently: `escalation` on the job and in its result, and the `retrying` event, say so. When that retry runs out of memory too, or no attempt is left, the job ends with this code |
| `source_unavailable` | the runner could not fetch its source archive (for example because the worker that held it restarted); nothing ran. Retryable: requeued once within `max_attempts`, after the old Pod is gone. The worker's address and the cause are in the API's log (`source relay: no archive`), not in the job |
| `runner_failed` | the Pod ended without a result line, or the runner crashed (for example exit 101); terminal; `error.details` carries the pod status and log tail |
| `timeout` / status `timed_out` | the job's `timeout_seconds` (default 900) expired; the Pod is reaped |
| check `output_tail` starts with `...[output truncated:` | the step wrote more than 32 KiB; the first error lines and the tail are kept, the middle is cut |
| `log.artifact` (`kind: runner_log`, `format: coding.log/1`) | the retained full log of any Pod job, fetched with `POST /api/jobs/artifacts`; `log.truncated` is `true` when the 4 MiB cap cut it, `false` when it still begins with the runner's start line, and `null` when the beginning is missing or cannot be shown (the kubelet rotated the container log, or an older runner). `410 artifact_expired`: older than `CODING_RUNNER_LOG_RETENTION_SECONDS` |
| status `unsupported` | the runner has no plan for this kind or tree (scan/analyze name why); nothing ran |
| check `unavailable` | nothing for that scanner to do (no IaC marker, no auditor for the lockfile); not a pass claim |
| status `failed` | a check failed, or a scanner could not produce a readable report |
| `400 invalid_job_input` on `command` | argv named a program/subcommand/flag outside the compiled-in allowlist, used `bash` for anything but a script path inside the tree, carried a URL, or exceeded the argument caps |
| `command` `timeout` / `cancelled` | the `CommandSpec.timeout` (or job deadline) expired, or the Pod received SIGTERM from cancel |

## Security and report kinds

## Local MCP adapter (Claude Code / stdio frameworks)

`coding-mcp` is a local stdio MCP server over the HTTP API, and `coding mcp-hook` is the
fail-closed PreToolUse hook that allows only `mcp__coding__*` and denies built-in tools. Tool
surface, stable error classes, journal semantics, revision pins and the owner-applied
`~/.claude/settings.json` snippets are in `docs/MCP.md`. The journal is append-only and
fsynced/locked; it stores aliases, revisions, job ids and idempotency keys only — never repo
content or tokens. Register the MCP server under the name `coding` so hook names match.

## Live no-bash proof harness

`scripts/live-proof.py` drives the multi-Python-source to single-Rust-repo loop against a live
coding service over HTTP only: a workspace from a Rust target repo with two protected read-only
Python source roots, search/symbols/read, multi-source analyze, a target edit, the format job
with its changed-file apply, a multi-slice evaluate (Rust target + Python slices), `repo_create`,
`github_op` delivery and PR feedback through `POST /api/github`. It submits no `command` job.

```bash
CODING_URL=https://<coding-host> python3 scripts/live-proof.py \
    --evidence docs/evidence/no-bash-loop.json
```

Exit 0 = every check passed; 1 = a scenario failed and the evidence file records the step and
error. The harness creates one workspace and one `conveyor-coding/no-bash-proof-<run>` repo per
run.

## Workspace engineering loop

- Protected roots: `POST /api/workspaces` and `/api/workspaces/import` accept `read_only: true`
  (recorded in `workspace_roots` with the root's origin); `/api/workspaces/status` returns
  `roots[]`. Any `apply`, `evaluate.changes`, `restore`, `import` or a `github_op` delivery read-only
  root is refused `409 path_protected` before a revision is written. A file belongs to its owning
  root (longest matching prefix): delivering a writable root — including root `""` for a
  workspace created from the target repository — commits only writable-owned files and excludes
  files under protected descendant roots; `output.root` naming a protected root is still refused.
  The multi-repository rewrite flow imports each source under `sources/<name>` with `read_only: true`
  and leaves only the target root writable.
- `POST /api/workspaces/list|delete|restore` list, delete and restore a workspace (paths or the
  whole tree). `restore` takes an optional `revision` (default: the creation/base snapshot,
  revision 0) and reports `changed: false` without bumping the revision when the tree already
  matches; an unknown revision is `404 revision_not_found`.
- `POST /api/workspaces/revisions` lists the immutable revision history (`limit`, `after`
  cursor; entries carry `revision`, optional `label`, `cause`, `files`, `bytes`, `created_at`).
  Revision 0 is the creation/base snapshot and every apply/import/restore records its resulting
  revision. `POST /api/workspaces/checkpoint` labels a revision (`label` or `name`, default the
  current revision) without moving it.
- A job source `{"kind": "workspace", "id": …}` (and every workspace slice in `evaluate.sources`,
  plus `github_op` workspace delivery) may pin `revision: N`. A pin that is already stale is
  refused at submission with `409 revision_conflict` naming `details.current_revision`. A reading
  job then runs on the revision it was submitted with; a queued `format`, `lock`, applied
  `dependency_upgrade`, mutating `command` or `github_op` with a pin fails with the same code as
  soon as the workspace moves.
- A gate on a workspace, inline or uploaded tree without the profile's marker file is refused with
  `400 profile_marker_missing`; `details` names the matching profiles and usable directories.
- `POST /api/jobs/cancel` and `POST /api/jobs/events` are static-POST twins of the path-templated
  job routes, so callers without path templating can cancel and follow a job. `POST /api/jobs/list`
  lists a tenant's jobs (id cursor, optional kind/status filters).
- Worker-side kinds (`github_op`, `repo_create`, repo reads) are not subject to the 52 KiB Pod-spec
  cap; `evaluate.changes` is bounded separately at 8 MiB because the worker applies it before the
  Pod spec. Idempotency keys compare a request hash (`409 idempotency_conflict` on mismatch) and
  a key becomes reusable once its job ends non-succeeded.
- A job's `input.sources[]` entry may carry `root` (a relative subdirectory) so one workspace with
  several projects (e.g. a Rust target at root and Python services under `sources/...`) runs each
  profile's plan in its own project root. `format`/`lock`/`dependency_upgrade` accept the same form
  and return changed files with paths relative to the workspace root.
- `evaluate` accepts either one workspace source or named workspace slices; `evaluate.kind`
  (`check` default, `test`, `lint`, `build`) chooses the plan and `evaluate.target` names the slice
  whose workspace receives the trial changes.
- Workspace `write` accepts `encoding: "gzip+base64"` with `base64`, so a job result's
  `files[].data` applies directly.
- Shared limits (`src/limits.rs`): 256 MiB compressed, 1 GiB uncompressed, 100 000 entries,
  32 MiB per file, 1 GiB workspace total. `POST /api/workspaces/import` skips oversize or
  unsupported entries and reports them in `skipped: [{path, reason, size}]` (existing collisions
  are `existing_skipped`); only malformed archives fail the import. Safe relative symlinks are
  stored as link entries (target text, git mode `120000`) and never followed; escaping links are
  skipped and reported.
- Binary reads: `/api/workspaces/read` returns `encoding: "base64"` with `data`, `sha256` and
  `truncated` for binaries (capped at 512 KiB inline); a symlink reads as its target text. Use
  static `POST /api/workspaces/blob` with `{id, path, offset?, length?}` for base64 chunks up to
  the 32 MiB file cap (`truncated`, `next_offset`); without `length` a call returns 64 KiB.
- Bulk download: `POST /api/workspaces/archive` with `{id, revision?}` streams a reproducible
  gzip tar of the whole tree (current or recorded revision) in one request, with
  `x-workspace-revision` and `x-workspace-files` headers. It is tenant-scoped, refuses a
  not-ready workspace (`409 workspace_not_ready`), a missing blob (`409 workspace_blob_missing`)
  and a tree over the shared caps (`413 workspace_too_large`), and streams in bounded batches
  rather than buffering the tree. Verify it against `POST /api/workspaces/tree`
  (path/bytes/sha256 per entry); the route is HTTP-only (not an action-catalog/MCP tool).
- `check`/`test` results include structured `tests[]` parsed from `pytest`/`nextest` JUnit reports,
  Bun's JUnit reporter, CTest's `--output-junit` report, Maven surefire / Gradle JUnit XML
  (falling back to their console summaries), Go's `go test -json` stream and dotnet's TRX report
  (falling back to its console summary).
- `js` selects bun/npm/pnpm from the lockfile or `package.json` `packageManager`; `go` runs
  gofmt/vet/build/test; `c` runs cmake/ctest or make plus clang-format; `java` runs Maven or
  Gradle plus google-java-format; `csharp` runs dotnet format/build/test. `evaluate` detects the
  profiles from the workspace root markers in the order rust, python, js, go, c, java, csharp.
- `github_op` `output` accepts `include`/`exclude` path globs, `root` (workspace subtree mapped
  to the repo root), `prune` (opt-in deletions limited to the recorded import base), and
  `mark_ready`; an existing open PR has its title/body updated only when changed and an
  already-ready PR is a no-op. `outputs[]` delivers several repositories in one job. A workspace
  delivery whose base branch moved is refused (`workspace_base_stale`) before any write, unless
  `allow_moved_base` is set and no file changed on both sides. `output_branch_conflict` and
  `output_branch_moved` mean the delivery branch has commits the workspace does not know: fetch and
  merge the branch, or deliver with `expected_head` set to the head you have reviewed.
  `output_branch_rewound` means commits were removed from the branch, or the branch was deleted,
  and the workspace still has them. `unresolved_conflict` means the workspace files come from a
  merge or rebase that was never finished.
  `workspace_import_incomplete` names files the workspace does not hold as the commit does; such a
  repository is changed from a git clone. `workspace_import_unverified` is retried, or solved with
  a new workspace.
- `command` runs one bounded, allowlisted argv directly in the Pod (no shell): `input.command:
  {argv, cwd?, mutates?, services?: {postgres, redis}, timeout?}`. Example codegen/migration:
  `{"kind":"command","input":{"source":{"kind":"workspace","id":"…"},"command":{"argv":["sqlx","migrate","run"],"mutates":true,"services":{"postgres":true},"timeout":300}}}`.
  A script of the source tree runs as `{"argv":["bash","scripts/ci/gate.sh","--flag"]}`: the path is
  relative to `cwd`, must be a file inside the tree, and comes directly after `bash` (no `-c`, no
  other option); the arguments after it are literal. A script that reads git history needs a `git`
  source with enough `depth`: an uploaded or workspace source has no `.git`, and the Pod gets no
  GitHub credential after the checkout, so a script's own `git fetch` works for a public repository
  only.
  `argv` is validated against the compiled-in allowlist at create and in the Pod; `mutates: true`
  returns changed files gzip+base64 in `result.files`, or in the job artifact when there are many,
  and removed files in `result.deleted_files`. `job_apply_files` or `POST /api/workspaces/apply
  {id, expected_revision, job}` applies all of them or none. The API must be live before the
  runner that reports deletions; an older API or MCP adapter refuses such a set, it never applies
  a part of it.
  Lazy throwaway Postgres/Redis export `TEST_DATABASE_URL` / `DATABASE_URL` and
  `TEST_REDIS_URL` / `REDIS_URL` to that child only. Roll the image digest and
  `CODING_RUNNER_COMMAND=1` together; without the flag a command job is refused
  `sandbox_not_configured` before any Pod.

`POST /api/jobs` with `kind: scan` runs betterleaks (secrets), a dependency audit chosen by the
tree's manifest (cargo-audit for `Cargo.lock`, pip-audit for Python, `trivy fs` for any other
known lockfile) and, when the tree carries IaC files, an `iac` check (`trivy config`).
`kind: analyze` selects families with `input.analyze.families` (`structure`, `complexity`,
`duplication`, `dependency`, `quality`, `hunts`; omitted/empty = all applicable to the detected
ecosystem). Optional `input.analyze.scope` (`path_prefix`, `include`, `exclude`, `languages`)
applies to the file-walking families (`structure`, `complexity`, `duplication`) and gates the
Rust `quality`/`hunts` clippy run: this gating applies when any path restriction (`path_prefix`,
`include` or `exclude`) is set — a scope that sets none of them (no scope, or a languages-only
filter) keeps the whole-workspace `cargo clippy --all-targets --locked` run as before.
Include/exclude globs cannot be mapped onto cargo's package selection, so a scope carrying them
(with or without `path_prefix`) skips the family as `degraded` with a reason naming the scope
instead of running over the whole workspace. When `path_prefix` is set without globs, clippy
runs only for Rust crate manifests inside the path scope (each with `--manifest-path`) and skips
the family as `degraded` with a reason naming the scope when no crate lies inside it (including
when the 50,000-file manifest walk is truncated); on a crate failure it reports the completed
packages honestly and stops at the failing one, so it never compiles the workspace outside the
requested scope. Each family report
records `scope_applied`, `scope_note` and, when a scope was requested, `scope` with `applied`,
the effective `path_prefix`/`include`/`exclude` and `skipped_outside_scope` entries with reasons;
filtering happens before the 5,000-file analysis cap (512 KiB per file, 50,000-file raw walk cap). Optional
`input.analyze.duplication` carries `config: "repo"` (bounded `.jscpd.json` subset:
`path`, `ignore`, `minTokens`, `minLines`, `threshold`; never executed; entries accept `./` and
trailing `/`; recognized but unimplemented keys such as `gitignore` are listed in
`config.unimplemented`), `min_tokens`, `min_lines`, `min_similarity_bp` (default 6500),
`kinds`, `threshold_bp`, `report: "inline"|"artifact"`, `granularity` symbol|block|both,
`block_min_tokens` (default 30), `block_min_lines` (default 3) and optional `use_default_excludes`
(when unset, built-in default excludes apply for config-off and are disabled when a
`.jscpd.json` is read so the repo `ignore` list is authoritative); request values win over repo
config over defaults and the report records provenance. `result.analysis[]` reports each family
as `ran`, `failed` or `unsupported` with a reason: `structure` (files/symbols/LOC), `complexity`
(bounded top-N per-function metrics), `duplication` (deterministic exact/normalized/near
clusters over tree-sitter units plus HTML/Jinja element/macro/block regions, CSS rule blocks,
Svelte script/style/markup units and top-level SQL statements with stable `cluster_id`, `granularity`, `similarity_metric`, `locations_total`/`locations_omitted`,
per-location spans, `duplicated_lines`, `ratio_bp`, `removable_lines`, exact+normalized subset
metrics, `files_with_duplicates`, `units`, `by_kind[]`, report-level `complete`, `truncated`,
closed `truncation_reasons` plus numeric `truncation_details[]`, optional `gate`, `coverage`
with per-reason skip counts, `scope`, `exclusions`, `config`, `options`), `dependency`
(lockfile/manifest inventory), `quality` (clippy, ruff, eslint, `go vet`) and `hunts` (clippy
security lints, ruff `S`, semgrep community rules). For duplication: `complete` is `true` only
when there are no `truncation_reasons` and `items_omitted == 0` (inline `items` holds every
cluster/location the engine produced; equivalent to `!truncated`); `coverage.complete` means
only file walk/read coverage. Inline `items` rank exact, then normalized, then near, then by
size. `duplicated_lines` is the `duplicated-lines-union/v1` union of inclusive member line spans
across retained clusters, merged per path; `ratio_bp` divides by `units.loc_parsed`. `gate`
carries `basis`, `kinds`, `threshold_origin`, exact-compared `passed` and
`exact_normalized_value_bp`/`exact_normalized_passed`, `comparable_to_jscpd: false`, and
`enforced: false`; a failing gate marks the `analysis:duplication` check `failed` with a reason
while the job stays `succeeded`. With `report: "artifact"` the self-contained payload
(`coding.duplication/4`; `/2`/`/3` still accepted on upload; full metadata, truncation details, gate, exclusions, config and every
retained cluster with all member locations) is uploaded by the Pod to
`POST /api/jobs/artifacts/upload` (gzip+json, sha256 over the uncompressed JSON) and the
inline report carries its `artifact` manifest; the tenant fetches it with
`POST /api/jobs/artifacts {id, kind: "duplication_report", source?}`, which returns the exact
uploaded uncompressed bytes so `sha256(body) == artifact.sha256`. Findings are on both the
check and family report (`file`/target `path`, `line`, rule `id`, message `title`); a green job
means the analyzer ran, not that the tree is clean. A missing analyzer binary/ruleset or an
unsupported ecosystem family reports `unsupported` with the reason — never a silent empty result.

`POST /api/workspaces/symbols` outlines Rust, Python, JS/TS, Go, C/C++, Java and C# definitions
and imports with aggregate caps across files; an unsupported file language is named in
`unsupported[]`.

### Semantic-redundancy candidates

`POST /api/workspaces/redundancy` (body `{id, path_prefix?, include?, exclude?, languages?}`;
catalog action `analysis.redundancy`; job kind `redundancy` with the same scope options in
`input.intelligence`; MCP tools `workspace_redundancy` and the generated
`coding_action_analysis_redundancy`) returns `coding.redundancy/1` over a pinned workspace
snapshot. It complements the token-based duplication engine by pairing symbols whose structural
signature matches (same callee target ids, imported file ids, route ids, data entity ids and
linked test/scenario ids) even when their tokens differ, plus component dependency/route
candidates and Gherkin step-shingle scenario candidates. Thresholds are fixed and echoed in
`limits`: structural pairs need at least 3 shared features and containment >= 60% (6000 bp) in
the same ecosystem; component pairs at least 2 shared dependency/route features and >= 60%;
scenario pairs at least 2 shared normalized step bigrams and >= 60%. Pairwise comparisons are
partitioned into fixed per-phase shares of the 125 000 total so one dense phase cannot starve the
others: structural symbols 62 500 (50%), components 31 250 (25%), scenarios 31 250 (25%), echoed
in `limits.max_structural_pair_comparisons`, `limits.max_component_pair_comparisons` and
`limits.max_scenario_pair_comparisons` (their sum equals `max_pair_comparisons`; unused share is
not carried between phases, and a phase that hits its share sets `truncated`). Output is
deterministic and bounded (`truncated`, stable candidate ids independent of line moves, `digest`).
Symbol selection, structural pair scanning and structural candidate selection are round-robin
across ecosystems (`limits.symbol_selection` and `limits.candidate_selection` are
`round_robin_by_ecosystem`) so one ecosystem cannot exhaust the structural share or fill the
per-kind cap alone; `symbols_by_language` and `candidates_by_language` report per-language
available/considered/truncated counts (including a language whose structural pair scan stopped at
the structural share).

**What it proves:** only that two endpoints share those structural features above the fixed
thresholds. It does **not** prove semantic equivalence, duplicate behaviour, dead code or a
safe merge — a human or agent must adjudicate each candidate (and inspect the code) before
acting on it. A section with no data (for example no `.feature` files) is empty, never
fabricated; the route never calls an LLM, network or Pod.

Limitations: symbol signatures derive from static graph edges (candidate-confidence call edges
are excluded, imports are file-level, and data-entity links are name/span token matches rather
than type-resolved SQL usage); language groupings are lexical (JS/TS share one ecosystem); the
candidate pool is capped at 500 symbols/components/scenarios, 125 000 pairwise comparisons split
into fixed per-phase shares (62 500 structural, 31 250 component, 31 250 scenario), 100 candidates
per kind and 300 total; structural pairs are scanned and candidates fill the 100-per-kind cap
round-robin across ecosystems (per-language accounting in `candidates_by_language`), after which
`truncated` is set.

The report kinds answer beside them: `crate_map` (a `uv.lock` tree's direct `PyPI` dependencies
against the compiled-in crate table), `dependency_upgrade` (newest release of each direct
dependency for Rust/Python/JavaScript/Go, with C/C++/Java/C# answering `unsupported`), `sbom`
(syft, `CycloneDX`) and `image_scan` (trivy over `input.image`, OS packages only). A tree without the marker a kind needs gets a check `unavailable` or an `unsupported`
job — never an empty pass.

The capabilities are flags on the worker and are raised only with the image that carries them:
`CODING_RUNNER_SCAN`, `CODING_RUNNER_ANALYZE`, `CODING_RUNNER_ANALYZE_OPTIONS` (analyze
scope/duplication options), `CODING_RUNNER_ANALYZE_BLOCKS` (AST statement-block duplication),
`CODING_RUNNER_OPTIONS` (the `skip_doc_tests` option),
`CODING_RUNNER_CRATE_MAP`, `CODING_RUNNER_DEPENDENCY_UPGRADE`, `CODING_RUNNER_SBOM`,
`CODING_RUNNER_IMAGE_SCAN`, `CODING_RUNNER_JS`, `CODING_RUNNER_GO`, `CODING_RUNNER_C`,
`CODING_RUNNER_JAVA` and `CODING_RUNNER_CSHARP`. All are off unless set. A job of a kind the image does not
implement is refused at create time with `sandbox_not_configured`, before a Pod exists. Roll a
capability in **one** gitops commit — the new runner digest and the flag together; setting a flag
against an old digest is a deployment error, not a job failure.

The runner image bakes betterleaks 1.10.1, cargo-audit 0.22.2, ruff 0.17.6, pip-audit 2.10.1,
trivy 0.76.2, syft 1.57.0 and semgrep 1.188.0 with the community ruleset pinned at commit
`a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`; the fleet betterleaks config is vendored at
`/opt/betterleaks/fleet.toml`. The language toolchains are pinned as Node.js 26.15.1,
pnpm 9.15.3, Bun 1.1.38, Go 1.23.4, Eclipse Temurin JDK 21.0.5_11, Maven 3.9.9, Gradle 8.10.2,
google-java-format 1.22.0 and .NET SDK 8.0.404, with cmake/ctest/clang-format from the Debian
trixie apt set; the image build smoke-checks every version.

### Which failure class is this?

| signal | meaning |
|---|---|
| `sandbox_not_configured` | the kind is not enabled on this worker's runner image; refused before a Pod was created |
| check `failed` | a scanner started but did not run or its report did not parse — infrastructure or tooling, not a verdict about the tree |
| check `unavailable` | there is nothing for that scanner to do (no IaC marker, no supported manifest); other checks may still decide the job |
| job `unsupported` | no scanner exists for this tree at all (a shell-only analyze, a tree without a resolved lock); nothing ran |
| family `unsupported` | `analyze` requested a family the ecosystem cannot run or the runner image lacks its tool/ruleset; `reason` names the gap |

### `image_scan` limitation

Only images from **public registries** can be scanned. A registry the runner cannot
authenticate to answers only a caller with credentials; the runner carries none, and its 401
would read like a verdict about the image. Such a reference is answered `unsupported` before any
network work. Scan it from a machine that has the pull credential, or publish a public tag for
the scan.

**`coding-security` is not deployed, by design.** The service was retired on 2026-11-18 by
gitops commit `e4dfe96659` (PR #5340, R11), which deleted the Python coding fleet including it;
its own `ci.yml` has no deploy job. Reinstating it needs a namespace, a VirtualService, an
ImagePolicy and the workspace/container model its routes assume (`CodingWorkspacesClient`), which
this service's git-tree jobs do not provide. The scan/analyze kinds above do not depend on it.

## Compilation cache (sccache)

A run Pod has only an `emptyDir`, so without a cache every job recompiles its dependencies. The
runner image carries sccache and the `coding-cache-proxy` binary; the worker switches the cache on
when `CODING_SCCACHE_BUCKET` is set.

- **The runner holds no storage credential.** The runner's sccache runs in anonymous S3 mode
  against a loopback cache proxy (`SCCACHE_ENDPOINT=http://127.0.0.1:4227`,
  `SCCACHE_S3_NO_CREDENTIALS=true`, plus the worker-fixed bucket/region/prefix). The runner
  container carries no storage credential, no `AWS_*` environment and no credential Secret
  reference. Before starting its sccache server the runner probes the proxy's `/healthz` within a
  bounded readiness window (default 3 s); an absent, slow or unhealthy proxy means the job runs
  uncached.
- **Worker-fixed per-tenant/repository prefixes.** The worker computes the scope at Pod creation
  from the job's tenant, repository and ref, never from a caller-supplied cache field:
  - an allowlisted git repository (`CODING_SCCACHE_WRITE_REPOS`) on its protected default branch
    (`CODING_SCCACHE_DEFAULT_BRANCH`, default `main`) reads and writes
    `<base><tenant>/<repo>/main/`;
  - a non-default ref (an unmerged branch) reads its own
    `<base><tenant>/<repo>/branches/<hash(ref)>/` prefix first with a read fallback to the
    repository main prefix, and may write only its own branch prefix;
  - uploaded, workspace, inline and non-allowlisted git sources are isolated to
    `<base><tenant>/uploads/<job>/`, reading and writing only that prefix.
  The repository segment includes a short hash of the canonical repository URL so two
  repositories cannot share a prefix. The prefixes always end with `/` and are boundary checked.
  A GitHub git source is fetched service-side and handed to the Pod as an upload transport, so
  the worker attaches the validated repository and ref as `origin` metadata on that prepared
  source; `scope_for` reads that origin (or a direct git source) and a caller-supplied `origin`
  is stripped before preparation, so a job can never choose its prefix.
- **Storage-side per-job scoping (STS session credentials).** At Pod creation the worker mints
  one short-lived storage session per job with the storage backend's STS `AssumeRole` API, signed
  with the worker-only parent identity (`CODING_CACHE_PROXY_STS_*`; the parent credential is a
  Secret reference in the worker deployment only and never enters a job Pod). The inline session
  policy is built from the worker-fixed scope only: `s3:GetObject` on the job's exact read
  prefix(es), `s3:PutObject` on its exact write prefix, and an explicit `Deny` on `s3:PutObject`
  requests carrying `x-amz-copy-source`. Listing, deletion, copy actions and every out-of-scope
  bucket/key are not granted. The session lifetime is the job deadline plus a 900 s margin (at
  least 900 s; a job needing more than the backend maximum runs uncached). A branch reads its own
  prefix and the repository main prefix but can write only its own prefix; a protected-main job
  reads and writes only main; uploads are isolated to the job's uploads prefix.
- **The native sidecar proxy.** A separate `cache-proxy` container runs as a Kubernetes native
  sidecar (`initContainers` entry with `restartPolicy: Always`) in the job Pod, built from the
  same digest-pinned runner image. Its sidecar-only environment receives the minted session as
  literal values `CODING_CACHE_PROXY_ACCESS_KEY_ID`, `CODING_CACHE_PROXY_SECRET_ACCESS_KEY` and
  `CODING_CACHE_PROXY_SESSION_TOKEN` (no Secret reference, no parent identity; a short-lived,
  prefix-scoped literal avoids per-job Secret objects and worker RBAC, while a mounted file
  would be visible to the same namespace readers), plus the backend
  `CODING_CACHE_PROXY_ENDPOINT`, `CODING_CACHE_PROXY_BUCKET`, `CODING_CACHE_PROXY_REGION`, ordered
  `CODING_CACHE_PROXY_READ_PREFIXES`, `CODING_CACHE_PROXY_WRITE_PREFIX`,
  `CODING_CACHE_PROXY_MAX_OBJECT_BYTES` and `CODING_CACHE_PROXY_TMP_DIR=/tmp` (a private 256 MiB
  `emptyDir`). It listens only on `127.0.0.1:4227` and runs restricted: non-root, read-only root
  filesystem, all capabilities dropped, no service-account token, no job files and no job spec.
  It accepts only `GET`, `HEAD` and `PUT` on the exact bucket and prefixes plus internal
  `GET /healthz`; it rejects query strings (no list/delete/copy/multipart), `x-amz-*` and
  non-allowlisted headers, absolute targets and other `Host` values, traversal and
  double-encoded paths, and objects over the size cap. Request bodies are buffered and hashed in
  its private temp volume before SigV4 signing and forwarding with the session credential,
  including the signed `x-amz-security-token` header, with at most two concurrent PUT buffers
  (2 × the 128 MiB ceiling fits the 256 MiB volume) and temp files removed on every exit; error
  bodies and logs carry no credential or backend configuration. `/healthz` answers 503 when the
  proxy has no complete session credential and 200 when ready; the worker does not create the
  sidecar at all when minting fails. Its liveness probe runs `/usr/local/bin/coding-cache-proxy
  --healthcheck` (GET `/healthz`), which treats both 200 and 503 as alive. A sidecar crash, OOM or
  restart never changes the Pod phase, and the worker reads only the `runner` container log.
- **Failure behaviour never changes the verdict.** An sccache wrapper failure re-runs the step
  once without the wrapper; if the step fails after that, that failure is the step's own verdict,
  never a cache-failure result. A cargo registry/scratch cache failure stays an infrastructure
  result. `result.cache` (`{hits, misses, errors}`) is present only when the runner-owned sccache
  server answered `--show-stats`; the job status never derives from cache availability. If the
  STS endpoint is unavailable, rejects the request, returns an unusable response, or no STS
  identity is configured, the worker logs a generic warning and creates the Pod without the
  cache-proxy sidecar, without any cache environment and without any credential; the job runs
  uncached. A no-cache tenant's Pod carries no cache environment, no proxy sidecar, no credential
  or Secret reference and no cache volume.
- **Pod resources meet the namespace limits and keep the limit totals.** The proxy requests
  10m CPU / 32Mi memory and limits 100m CPU / 64Mi, with a 256 MiB `emptyDir`; 32Mi meets the
  namespace `LimitRange` minimum Container memory of 32Mi (and 10m meets its 10m CPU minimum),
  and every container stays within the 6 CPU / 20Gi maximum. The runner container's limits
  subtract 64Mi/100m and its requests subtract 10m CPU / 16Mi memory, so the Pod limit totals
  remain 19Gi/4 CPU for heavy jobs and 2Gi/1 CPU for light jobs, and the Pod CPU request totals
  remain 1 CPU (heavy) / 500m (light). The Pod memory request totals are 16Mi above the base tier
  to cover the sidecar's 32Mi request: 2064Mi heavy (about 2.02Gi) and 1040Mi light (about
  1.02Gi). The namespace request quota is 8 CPU / 24Gi: eight heavy Pods request 8 CPU and
  about 16.1Gi, within both caps.
- **Required provisioning (separate change).** The worker image and runner image built from this
  code and pinned by digest (the runner image carries the session-token proxy), plus:
  1. a regular storage user (not a service account or temporary credential) whose policy grants
     only `s3:GetObject` and `s3:PutObject` on the cache base prefix
     (`arn:aws:s3:::<bucket>/<base-prefix>*`) — no list, delete or multipart management actions;
  2. a Secret in the worker namespace (for example `coding-cache-proxy-sts`, keys `access_key`
     and `secret_key`) referenced by the worker Deployment as
     `CODING_CACHE_PROXY_STS_ACCESS_KEY` / `CODING_CACHE_PROXY_STS_SECRET_KEY`, together with
     literal `CODING_CACHE_PROXY_STS_ENDPOINT`, `CODING_CACHE_PROXY_STS_ROLE` and optional
     `CODING_CACHE_PROXY_STS_REGION`;
  3. worker network egress to the storage endpoint (STS and S3 APIs share the origin).
  Provision the parent identity and worker variables before rolling the worker; until then jobs
  run uncached. After verification, retire the static job-secret path: remove the former
  `coding-cache-proxy` Secret from the runs namespace, drop `CODING_CACHE_PROXY_SECRET` from the
  worker, and withdraw the static proxy storage identity.
- **Live test-bucket verification (pending after provisioning; not run in CI).** CI covers the
  policy builder, an independent policy-evaluation matrix, the signed STS request vector and a
  local mock STS/Pod smoke test. Real storage behaviour still needs a separate non-production
  test bucket with two made-up prefixes: confirm own-prefix GET/PUT succeeds through a session
  credential, and that cross-prefix GET/PUT, list, delete, copy (`x-amz-copy-source`) and
  multipart copy are refused; record the exact storage version and whether its session-policy
  evaluation honours the copy-denial condition. Note that S3 authorizes multipart create/parts
  under `PutObject`, so those stay confined by the exact write-prefix resource rather than by a
  separate action; every request is resource-scoped to the job's prefixes.
- **Retention sweeper (follow-up, not a job credential).** Expiry and cleanup need their own
  delete-only identity (`s3:ListBucket`/`s3:DeleteObject` confined to the cache base prefix),
  never issued to job Pods; quota and retention policy remain a separate follow-up. Job session
  credentials deliberately carry no list, delete or copy grant.
- **Same-uid `/proc` hardening.** The runner sets `PR_SET_DUMPABLE=0` at startup so a same-uid
  child cannot read `/proc/<runner>/environ` (the job spec and any remaining job-scoped token).
  Children still run with the explicit environment allowlist. The `/proc` confinement test is
  meaningful on Linux (the CI target) only; on a host without `/proc` that probe is vacuous.
- **Credentials stay in the sidecar.** Every repository-controlled child (build script, compiler,
  test binary, package manager, bounded command, parity side service) runs with an explicitly
  constructed environment that carries only the non-secret client settings naming the local
  sccache server port and the client I/O-error fallback — never a cache backend setting, cache
  credential, the job spec or a token. Every production process start goes through one helper; a
  CI guard refuses new direct starts (the build script is the reviewed build-time exception).
- **Verify it actually cached.** The result carries `cache {hits, misses, errors}` when sccache
  answered, and the Pod log prints `sccache hits=… misses=… errors=…`. ⛔ Never take the job's exit
  code as evidence: sccache logs a cache error and compiles anyway, so a broken cache looks exactly
  like a green job that got slower.
- **Cold vs warm** is measured on the same commit: the first run after a prefix is empty is cold,
  the next two are warm, and the median of the warm runs is the number that matters to a
  pre-commit gate.

### No-cache job mode

`CODING_SCCACHE_DISABLED_TENANTS` lists tenant ids (comma-separated, trimmed; 1..=128 bytes of
ASCII alphanumeric, `-` or `_`; uuid strings fit). A job of a listed tenant runs with **no cache
credential at all**:

- The worker builds the Pod without cache environment and without the `cache-proxy` sidecar:
  no `SCCACHE_*`, `RUSTC_WRAPPER`, cache `CARGO_INCREMENTAL` or credential Secret references. No
  cache Secret, cache volume or proxy temp volume is added.
- The job spec carries `no_cache: true` and no `dependency_cache` offer (no signed cache URLs).
  The runner never starts or queries sccache for such a job, drops `RUSTC_WRAPPER` from every
  child, runs the plain compiler/build/test and reports the usual verdict with `result.cache`
  absent.
- **Cost:** those tenants' jobs are cold builds — every dependency compiles again in each Pod.

**What `CODING_SCCACHE_DISABLED_TENANTS` means:**

- **Absent** (not in the environment): unchanged; the cache is on for every tenant. The worker
  logs one info line saying the disabled-tenant list is not set.
- **Present and valid**: the listed tenants get no cache; other tenants are unchanged. The worker
  logs the listed tenant ids (ids only, no secrets).
- **Present but empty, blank, non-UTF-8 (unreadable), or containing an empty/malformed token**:
  the compilation and dependency caches are disabled for **every** tenant, with a warning log
  line. It never falls back to cache-on.
- **Rollout order:** roll the runner image that understands `no_cache` first, then set the
  variable on the worker. It is an ordinary deployment environment variable and can be set
  together with `CODING_ADMITTED_TENANTS` in one deployment edit when the designated tenant is
  known. This repository changes no deployment.

**What remains in a cache-disabled job Pod** (names only; no secret values):

| Part | Contents |
|---|---|
| container `env` | `CODING_JOB_SPEC`; optionally `CODING_RUNNER_CARGO_JOBS` (a compile-job count, not a credential) |
| `initContainers` | absent (no cache proxy sidecar) |
| `volumes` / `volumeMounts` | only the `scratch` `emptyDir` (8 GiB) mounted at `/tmp`; no Secret or cache volume |
| `envFrom` | absent |
| `imagePullSecrets` | `registry-pull-secret` (used by the kubelet to pull the image; never mounted into the container) |
| service-account token | not mounted (`automountServiceAccountToken: false`) |
| `CODING_JOB_SPEC` fields | `job_id`, `tenant_id`, `kind`, `workspace_id`, `attempt`, `deadline_seconds`, `no_cache`, `input` (source and options), and when the kind needs one, `files_upload` / `artifact_upload` / `build_upload`; **no** `dependency_cache` |

The job's own short-lived capabilities remain in `CODING_JOB_SPEC`: a source fetch capability
token (`input.source[].token`, valid 30 minutes from mint), and for mutating/report/builder kinds
an upload capability token (`files_upload.token`, `artifact_upload.token`, `build_upload.token`,
valid for the job timeout plus 300 s). The runner sets `PR_SET_DUMPABLE=0` at startup so a
same-uid child cannot read `/proc/<runner>/environ`; children see only their explicit environment
allowlist. Git sources are fetched worker-side and reach the Pod as upload sources, so no GitHub
installation token is in the Pod; there is no bucket credential and no signed dependency-cache
URL. This mode removes cache credentials; it does not remove the job's own source/upload
capabilities, which are protected by the child environment allowlist and the non-dumpable runner.

## Dependency cache

sccache answers compiler calls, but with 0 misses cargo still updates the index, downloads every
crate and starts one wrapper call per unit. The dependency cache stores the built registry crates
of a workspace, so cargo finds them fresh and does none of that.

- **Scope.** One object per tenant, workspace (or git URL), ref and kind, for `build`, `test`,
  `check` and `lint` jobs with one Rust source, and for a `command` job whose source is a single
  Rust tree (`Cargo.toml` at its root) or whose argv starts with `cargo`. Any other command runs
  untouched: no restore, no save and no `cache` field. Uploads and inline trees are not cached:
  they name no ref the service can check.
- **Refs.** A job never restores what another branch left. For a git source the ref is the one the
  job names; for a workspace it is the current branch plus the repositories and refs its files
  were fetched from. The first job of a new branch is therefore cold. Within one workspace and ref the
  jobs trust each other: use a separate workspace for code you do not trust.
- **Isolation and storage-side per-job scoping.** The worker derives the object key from the
  authenticated claim only and, for each cache-eligible job, mints **two** short-lived storage
  sessions through the storage backend's STS `AssumeRole` API using the worker-only parent
  identity:
  - a **read** session whose inline policy allows only `s3:GetObject` on the exact object key
    resource (`arn:aws:s3:::<bucket>/<key>`, no wildcard), used to sign the GET URL;
  - a **write** session whose inline policy allows only `s3:PutObject` on the same exact object
    key resource, denies `PutObject` carrying `x-amz-copy-source`, and is used to sign the PUT URL.

  Neither session policy grants list, delete, copy, multipart or bucket actions, and no job input
  can influence the key or the policy. The session lifetime is the job deadline plus a 900 s
  margin (minimum 900 s, capped at the backend maximum of seven days); a job whose deadline needs
  a longer session gets no offer and runs uncached. Each presigned URL carries
  `X-Amz-Security-Token` in its signed query string, and its lifetime is capped at the session's
  remaining lifetime minus a small margin, so a URL never outlives its session. The Pod spec
  carries only the two presigned URLs; no session credential, session key or parent credential is
  written into the Pod, the spec or the logs.
- **Required parent storage identity policy.** The worker's parent identity (from the worker-only
  Secret `coding-dependency-cache` with `access_key` and `secret_key`) needs:
  - bucket level on `arn:aws:s3:::<bucket>`: `s3:GetBucketLocation`, `s3:ListBucket`,
    `s3:ListBucketMultipartUploads`;
  - object level on `arn:aws:s3:::<bucket>/*`: `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`,
    `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts`;
  - a `Deny` on `s3:PutObject` with `Condition: {"Null": {"s3:x-amz-copy-source": ["false"]}}`
    (defense in depth; it intersects session credentials too).

  Do not add an `sts:AssumeRole` action to this policy: some storage backends reject that action
  in an identity policy and do not require it for `AssumeRole`. The backend endpoint serves both
  S3 and STS from the same origin (`CODING_DEPENDENCY_CACHE_ENDPOINT`).
- **Failure fallback.** An STS HTTP error, timeout, rejected policy or unusable response, or an
  absent/invalid STS configuration, logs a non-secret warning (HTTP status and XML error code
  only; never a response body, URL, secret or session token) and returns no offer. The job runs
  uncached and cache availability never decides the job verdict. The STS call is bounded (2 s
  connect, 5 s total) so minting cannot block a job worker for long.
- **Clean-up.** The hourly sweep (`sweep_loop`) still uses the parent static credential for its
  list and delete requests; it never runs on a per-job session. Splitting the sweep onto its own
  delete-only storage identity, never issued to job Pods, is a separate follow-up.
- **⛔ A bucket of its own.** The sccache credentials are held by the runner process and its
  sccache server (never by a child's environment), and other clients may hold one for the whole
  sccache bucket, so no prefix there is safe. When
  `CODING_DEPENDENCY_CACHE_BUCKET` equals `CODING_SCCACHE_BUCKET` the worker logs `dependency
  cache: disabled by its configuration` and runs without the cache. The worker cannot see bucket
  policies: check that no other identity reaches the new bucket.
- **Never a verdict.** Workspace crates are never stored. Another toolchain or image, a damaged
  archive, a missing bucket, an STS or session failure or a time limit means a build without the
  cache; a step that fails on dependency files runs again without them.
- **Time limits.** The restore request and its headers wait at most 90 s. Once the GET response
  declares the archive size, the download, unpack and install share an allowance of
  `90 s + archive_size / 1 MiB/s` (about 706 s for a 616 MiB archive and 900 s for the
  1.5 GiB maximum; when `Content-Length` is absent the offer's `max_bytes` sizes it), capped at
  900 s and never past the job deadline. A save packs under a bounded allowance (at most the
  900 s ceiling) and then uploads within `180 s + archive_size / 4 MiB/s` (about 334 s for a
  616 MiB archive, capped at 900 s) sized from the compressed archive, always stopping 45 s
  before the job deadline so the result line is written. A transfer that stalls or outlives
  its allowance ends as `not restored (time limit)` or `not saved (time limit)` and the job
  goes on without the cache.
- **Switching it on.** Roll the runner image first: an older `coding-runner` refuses a spec with
  the `dependency_cache` field. Then set the variables on the worker, enable the parent storage
  identity with the policy above and point the worker Secret at its `access_key` / `secret_key`.
  The worker needs egress to the endpoint for STS and the clean-up; the run Pods need it for the
  archives.
- **Verify.** The Pod log prints
  `== dependency cache: restored units=… bytes=… generation=… ms=… download_ms=… unpack_ms=…`,
  `not restored (…) ms=… download_ms=… unpack_ms=…`, `saved … ms=…`, `unchanged` or
  `not saved (…) ms=…`. The phase fields split the restore cost into `download_ms` (GET body to
  the archive file) and `unpack_ms` (unpack and install), with 0 for a phase not reached, and
  never change the verdict.

### Measure the dependency cache

No speed-up has been measured. After the rollout, before the cache stays on:

1. Take one large workspace, `kind: lint`, the same memory tier and `CODING_RUNNER_CARGO_JOBS`, and
   nothing else running on the worker. Run it until sccache reports 0 misses.
2. **Off** (bucket unset): three runs, each after an edit of one line in the same workspace crate.
3. **Cold** (bucket set, no object yet): one run. Expect `not restored (…)` and `saved …`.
4. **Warm**: three runs with the same edits as in step 2. Expect `restored …`; a run without that
   line does not count.
5. **New branch**: one run after fetching another ref. Expect `not restored (…)`.

Record for every run: the `duration_ms` of the clippy step, the `ms` of restore and save, the
Pod's start to finish, sccache hits and misses, and the time of the first `Checking <workspace
crate>` line. Only runs whose clippy step finished count: a step killed for memory has no duration.

Compare medians of the **whole job**, not of the step: restore and save are outside it. Keep the
cache on when warm is at least 60 s faster than off and cold is at most 60 s slower. Otherwise
unset the bucket.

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
