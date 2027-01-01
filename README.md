# coding

A single Rust service that queues code checks over HTTP, runs each one in an isolated Kubernetes
Pod (one Pod per job), and returns structured results. It carries no Docker and no container
runtime of its own.

Consumers:

- **Automation** — a code toolset over HTTP (`POST /api/jobs`, `POST /api/jobs/status`), and
  **MCP** — the remote Streamable HTTP endpoint at
  `https://api.nonagentic.ai/coding/mcp` (gated by `CODING_MCP_HTTP`, documented in
  [docs/MCP.md](docs/MCP.md)), or the `coding-mcp` stdio adapter for local clients.
- **Developers** — `coding check`, a pre-push/pre-commit gate that runs the repository's own
  checks in the same job image CI uses, from a machine with no toolchain and no Docker: cargo
  fmt/clippy/test for Rust, uv/ruff/ty/pytest for Python.
- **Browser** — the web console at `https://coding.nonagentic.ai` (`web/`, SvelteKit), which
  signs in through Keycloak (portal realm, confidential client `coding-web`) and proxies the
  coding API server-side. Keycloak gates only the browser host; every other consumer keeps the
  licence-bearer credentials below.

The service's API base behind the licence gateway is `https://api.nonagentic.ai/coding`
(paths are unversioned: `/api/<resource>`; the edge rewrites `/coding/` to `/` and injects the
caller's `X-Tenant-Id`).

## Web console and remote MCP

### Remote HTTP MCP

With `CODING_MCP_HTTP` enabled (truthy `1`, `true`, `yes` or `on`; default off), the `coding`
server serves a stateless **Streamable HTTP** MCP endpoint at `POST /mcp` — exposed through the
gateway as `https://api.nonagentic.ai/coding/mcp`. Requests are JSON-RPC 2.0 over
`application/json` with `Authorization: Bearer <licence-token>`; the edge licence gate (app
`coding`) injects the trusted `X-Tenant-Id` and the service never reads the bearer itself.
The endpoint speaks protocol `2026-07-28` and the SEP-2663 tasks extension
(`io.modelcontextprotocol/tasks`), advertising the same tool surface as `coding-mcp`. It is
stateless: no `Mcp-Session-Id`, no GET SSE stream, and task/alias/job state lives in Postgres
(`migrations/0013_mcp_http_state.sql`, tenant-scoped) so replicas share it without session
affinity. `CODING_MCP_HTTP_URL` overrides the loopback base URL the server calls its own API on
(default derived from `BIND_ADDR`). With the flag off the route answers 404 on every method.
The `coding-mcp` stdio binary remains the local adapter (journal file, unchanged) — see
[docs/MCP.md](docs/MCP.md).

### Web console (`web/`)

The console at `https://coding.nonagentic.ai` is a Kit 3 / Svelte 5 app in `web/` (Node 26) that
signs in through Keycloak's **portal** realm as the confidential client `coding-web`.

**Sign-in and session.** An unauthenticated browser opening the console is sent to `/login`,
which redirects (303) to Keycloak using Authorization Code + PKCE (S256). The OAuth `state`,
`nonce` and PKCE verifier are sealed into a short-lived encrypted `httpOnly` cookie
(`coding_oidc`, 10 min). `GET /auth/callback` checks the state in constant time, exchanges the
code with the client secret server-to-server, verifies the ID token against Keycloak JWKS
(issuer, audience, nonce), and stores the token pair in the AES-256-GCM encrypted `httpOnly`
`coding_session` cookie (envelope v2, `SameSite=Lax`, 12 h); an optional encrypted `coding_id`
cookie keeps the ID token only as the Keycloak end-session hint. Tokens never reach browser
JavaScript, browser storage, URLs, logs or page data. Legacy v1 licence-token cookies are
rejected. Access tokens are refreshed server-side (single-flight per refresh token, 60 s skew);
an upstream 401 triggers one forced refresh and retry, and a second 401 (or `invalid_grant`)
clears the session. Logout (`POST /logout`, and `GET /auth/logout`) clears the local cookies and
ends the Keycloak session (`id_token_hint` when available) with the post-logout landing on
`/login`. `/healthz` is the unauthenticated 200 liveness probe used by Docker and Kubernetes
(`/login` redirects to Keycloak, so it cannot be probed).

**Proxy and licence.** The browser never calls the coding API directly: same-origin
`/api/[...rest]` is a server-side BFF proxy that rejects requests without a valid session (401,
no upstream fetch), refuses cross-origin writes (403), whitelists headers and forwards the
Keycloak access token as `Authorization: Bearer <access-token>` to
`https://api.nonagentic.ai/coding` (no CORS). At the edge, JWT mode accepts the portal token and
resolves its `tenant_id` claim plus the tenant's active `coding` licence (granted via
portal.nonagentic.ai); a 402/403 licence denial is shown as an actionable message and keeps the
session. Licence-token paste login is gone.

**Keycloak gates only the browser console.** These use licence-bearer credentials:
`https://api.nonagentic.ai/coding` REST API, `POST https://api.nonagentic.ai/coding/mcp` (MCP
clients are not required to use Keycloak), the `coding-mcp` stdio adapter, the CLI `CODING_TOKEN`,
CI `CODING_GATE_TOKEN`, Claude Code/claude-fleet skills and the git hooks.

**Pages and task-first jobs UI.** Pages are `/login`, `/` (redirects to `/projects`), `/projects`
and `/projects/[id]/...` (repository-first overview, repositories, graph, insights, actions and
files), `/jobs` (composer and job list), `/jobs/[id]` (status, event log, cancel, readable result)
and `/access` (API base, MCP endpoint, licence-bearer curl and MCP client snippets; it states
Keycloak sign-in is not the API/MCP credential). `/jobs` leads with task presets derived from
`/api/capabilities`: **Find duplicate code** (`analyze`, families `["duplication"]`), **Full static
analysis**, **Security & dependency scan**, **Run tests**, **Lint**, **Build**, **Check**, plus
**Other job kind** for a
raw capability-listed kind with analyze-family checkboxes and advanced options JSON. Sources are
an archive upload (`.tar.gz`, gzip magic and size checked client-side, then `POST /api/sources`),
browser folder packing (deterministic sorted tar, gzip, default exclusions `.git`, `node_modules`,
`target`, `dist`, `build`, `.venv`, `vendor`, `caches` — visible and editable, all upload limits
enforced before upload), an allowlisted git repo (`owner/repo` + ref, depth 1, shown only when
capabilities allow git), inline files (48 KiB cap) or a workspace id. Repository allowlists are
deployment environment variables: `CODING_SOURCE_REPOS`, `CODING_OUTPUT_REPOS` and
`CODING_GITHUB_ADMIN_REPOS` accept `owner/name`, `owner/*`, `*/*` or `*`, while
`CODING_CREATE_ORGS` (`repo_create`) accepts `*` or an exact organisation login;
a repository the deployment's allowlist does not include is scanned by packing the local folder
or uploading an archive. A live **What will be scanned** panel shows the languages,
fixed duplication exclusions, fixed thresholds, caps and upload limits from capabilities; the
request preview is live JSON, the idempotency key rotates when the payload changes and is reused
on retry, blocked submissions list every reason, and 400/402/403/404/409/413/422/429/5xx
responses show an actionable callout while preserving the draft. Results render by shape:
duplication KPIs (files, LOC, clusters, duplicated lines), cluster kind/language/similarity/
tokens/lines and `path:start–end` locations with symbols, a truncation warning with the bounded
raw JSON still available, other analysis families with status/reason, checks with findings, and a
1 s polled event timeline.

`GET /api/capabilities` gains additive fields consumed by the console (`analyze_families`,
`scan_checks`, `sources`, `presets`, and per-kind `title`/`description`/`source_kinds`/
`requires_source`) — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Configuration.** `SESSION_SECRET` (required, ≥ 32 chars), `KEYCLOAK_CLIENT_SECRET` (required),
`ORIGIN` (e.g. `https://coding.nonagentic.ai`), `CODING_UPSTREAM` (default
`https://api.nonagentic.ai/coding`), `PUBLIC_KEYCLOAK_URL` (default
`https://auth.nonagentic.ai`), `PUBLIC_KEYCLOAK_REALM` (default `portal`),
`PUBLIC_KEYCLOAK_CLIENT_ID` (default `coding-web`), `KEYCLOAK_SCOPES` (default `openid profile
email`), plus `PORT` (default 3000), `HOST` (`0.0.0.0` in the container), `PUBLIC_APP_NAME`,
`PUBLIC_CODING_API_URL` and `PUBLIC_CODING_MCP_URL`. The `PUBLIC_KEYCLOAK_*` values are declared
private in the app: the browser only navigates to Keycloak, and token/JWKS calls are
server-to-server.

## Quality gate: `coding check`

```bash
# CODING_URL points at the service (or a tunnel to it)
CODING_URL=http://127.0.0.1:8687 coding check          # every check, one Pod
CODING_URL=http://127.0.0.1:8687 coding check --kind lint   # static checks only
CODING_URL=http://127.0.0.1:8687 coding check --profile python  # force a toolchain
CODING_URL=http://127.0.0.1:8687 coding check --dry-run     # show what would be sent
CODING_URL=http://127.0.0.1:8687 coding check --snapshot index   # what a commit would record
CODING_URL=http://127.0.0.1:8687 coding check --snapshot head    # what a push sends
CODING_URL=http://127.0.0.1:8687 coding check --gates build,test --snapshot head
                                                        # the pre-push gate: one upload, two jobs
coding hook install                                     # pre-push: build then test on HEAD
coding hook install --hook pre-commit --kind lint       # commit: lint on the index
git config coding.url http://127.0.0.1:8687             # what the hook reads

# Behind the licence-gated gateway (api.nonagentic.ai/coding) every request carries
# `Authorization: Bearer <token>`. The token comes from --token, CODING_TOKEN, then
# `git config coding.token` — in that order. It is never printed and the hooks never pass
# it on a command line.
git config coding.token "$CODING_TOKEN"
CODING_URL=https://api.nonagentic.ai/coding coding check
```

What it sends: a gzip tar of the selected **snapshot**. `--snapshot worktree` (the default) sends
every tracked file plus untracked-not-ignored files as they are on disk; `--snapshot index` sends
exactly what `git commit` would record; `--snapshot head` sends exactly what is committed, i.e.
what a push sends. `target/` and `.env` never travel, and a fixed set of secret-shaped names
(`*.pem`, `*.key`, `id_rsa*`, …) is skipped with a warning. Caps: 256 MiB compressed, 1 GiB
uncompressed, 100 000 entries, 32 MiB per file. The archive is stored once (tenant-scoped) and the
Pod fetches it back with a capability token minted per attempt, verifying its sha256.

Exit codes are the contract a hook branches on:

| code | meaning |
|---|---|
| 0 | every check passed |
| 1 | a check failed — the code is the problem |
| 2 | usage, configuration, or a kind this runner cannot execute |
| 3 | infrastructure: unreachable app, 5xx, timeout, cancelled, a dead runner |
| 130 | interrupted |

A **hook fails open**: only exit 1 blocks the push; an unreachable app lets it through with a
warning, because a gate that blocks work when the service is down gets deleted. The hook reads
`coding.url` / `coding.tenant` (and the client reads `coding.token`) from git config and refuses
to overwrite or remove a hook it did not write (use `--force`).

### What the gate is not

A green gate is evidence about the checks it ran, never CI parity. It does not run docker or
testcontainers; it does not know a repository's own CI `test_command` (agent's
`scripts/test-lean.sh` is not what runs); it does not run `cargo audit` or a secret scan. A Pod
compiles with one `CARGO_BUILD_JOBS`, so a large workspace can fail to finish inside its budget
— that is exit 3, a fail-open, not a verdict. Where `rbuild --gate` exists it remains the
authoritative local mirror. `check` is `lint` followed by `test`, in one Pod.

During polling, a `500`/`502`/`503`/`504` from a rolling deployment is retried for a bounded window
(about 12 s) before it is treated as infrastructure: a transient rollout does not fail the gate, a
persistent one still exits 3.

The hooks are snapshot- and gate-aware: the pre-push hook runs `build` and then `test` against
**HEAD** as two gates in **one** invocation — the snapshot is packed and uploaded once, then both
jobs reference that one source. A build failure stops before the test gate and the client prints
it as not run; the pre-commit hook runs its `--kind` (default `lint`) against the
**index**, i.e. exactly the commit.

Measured latency (one cold Pod): a tiny crate is 12–43 s end to end; a medium Rust workspace is
a few minutes (fmt + clippy + test). That is why pre-push is the default and `--kind lint` exists
for anyone who wants a commit-time gate.

### Profiles

The tree decides the toolchain; there is no language-specific job kind.

| profile | detected by | the `check` plan |
|---|---|---|
| `rust` | `Cargo.toml` + `Cargo.lock` | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked` |
| `python` | `pyproject.toml` | `uv lock --check`, `uv sync --all-extras --locked`, `ruff check`, `ruff format --check`, `ty check src`, `pytest -v --tb=short` |
| `js` | `package.json` or `tsconfig.json` | lockfile-selected bun/npm/pnpm install, `<pm> run lint`, `<pm> test` (bun emits JUnit), `<pm> run build` |
| `go` | `go.mod` | `gofmt -l .`, `go vet ./...`, `go test -json ./...` (JSON parsed), `go build ./...` |
| `c` | `CMakeLists.txt` or `Makefile` | `clang-format --dry-run --Werror`, `cmake` configure/build + `ctest` (JUnit) or `make` + `make test` |
| `java` | `pom.xml`, `build.gradle` or `build.gradle.kts` | `google-java-format --dry-run --set-exit-if-changed`, `mvn -B -Dstyle.color=never test` (surefire JUnit) or `gradle --no-daemon test` (JUnit); build `mvn -B -DskipTests package` / `gradle --no-daemon assemble` |
| `csharp` | a root `.sln` or `.csproj` | `dotnet format --verify-no-changes`, `dotnet build`, `dotnet test` (TRX report or console summary) |

Coverage (`options.coverage`) has a compiled-in plan and parser for every profile — Rust
`cargo llvm-cov`, Python `uv run --with pytest-cov` (injected unpinned so a project pin cannot
conflict), Go `go test -coverprofile`, JS bun lcov, C `gcovr --xml`, Java JaCoCo XML (Maven
plugin coordinates or Gradle `gradle --no-daemon --init-script .coding-jacoco.init.gradle test
jacocoTestReport`, where the runner-owned init script enables the XML report) and C# coverlet
`XPlat Code Coverage` Cobertura XML. `options.list_tests` is bounded for Rust, Python, Go, C
(`ctest -N`; a Makefile-only C tree answers `unsupported` at run) and C# (`dotnet test
--list-tests`); JS and Java answer `unsupported`. `format`
covers all profiles (Java runs `google-java-format --replace`, C# `dotnet format`); `lock` covers
Rust, Python, JS and Go. `dependency_upgrade` covers Rust (`Cargo.lock`), Python (`uv.lock`),
JavaScript/TypeScript (`package-lock.json`/`pnpm-lock.yaml`/`bun.lock` — npm, pnpm and bun, no
yarn) and Go (`go.mod`) for the outdated lookup and both `in_range` and `mode: latest` apply;
C/C++, Java and C# answer `unsupported` with an explicit reason.

`--profile auto` (the default) detects the profile from the packed tree; a repository carrying
several toolchains must choose with `--profile rust|python|js|go|c|java|csharp`, and a tree
without any recognised marker is a usage error before anything is uploaded. `rust` is the server-side default and the field is
omitted from the request for it, so a Rust job sends exactly the body it sent before profiles
existed. The runner checks the same marker again against the materialised tree and answers
`unsupported` (exit 2), never a failing check.

On a large Rust workspace, limit what is built: `coding check --gates test --package alpha
--features tls` builds and tests `alpha` alone (`--package` and `--test-target` repeat). Crates that
depend on it are not tested, and the result says so.

The Python plan mirrors the estate's Python CI command for command — including `ty check src`, the
archetype's scope: checking the whole project reports diagnostics in `tests/` that CI never sees,
and a gate stricter than CI blocks a push CI would accept. Two limits today: the image carries
CPython 3.12, 3.13 and 3.14 with `UV_PYTHON_DOWNLOADS=never` (a repository pinning another
version fails with uv's own message), and `--kind build` is `unsupported` for Python because the
Python archetype has no build gate to mirror. A project pin such as `requires-python =
">=3.12,<3.13"` is respected and never changed by `dependency_upgrade mode: latest`; migrating
it is an explicit workspace edit.

### Multi-source jobs (the unified run)

A job may carry several **named** sources instead of one:

```json
{"kind": "check", "input": {"sources": [
  {"name": "target",   "profile": "rust",   "source": {"kind": "git", "url": "https://github.com/o/target-rs", "ref": "<sha>"}},
  {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://github.com/o/source-py", "ref": "<sha>"}}
]}}
```

Each source is materialised at `/tmp/sources/<name>` (a single-source job keeps `/tmp/src`) and
its profile's plan runs against it, in the declared order, in the **same Pod and against the same
throwaway PostgreSQL/Redis**. That is how the rewrite gate's "pytest against the sources and the
target's tests on the same diff" is one run instead of two jobs that can disagree.

- 1–8 sources; names match `^[a-z][a-z0-9-]{0,31}$` and are unique.
- `input.source` and `input.sources` are mutually exclusive, and with `sources` the job-level
  `input.profile` must be omitted: each named source carries its own profile, and the runner
  re-checks each tree's marker before any step runs (`unsupported`, exit 2).
- Every check names its source (`checks[].source`), and the result lists `sources[]`
  (`name`, `kind`, `files`, `commit`); a single-source job keeps exactly its old result shape.
- The inline-text cap (48 KiB) is summed across sources, and the serialised input is bounded so
  the Pod's 64 KiB spec env can never overflow. A multi-source job can take longer than one plan:
  raise `timeout_seconds` when it does.

The worker refuses a `sources` job **before a Pod exists** when the pinned runner image predates
support (`CODING_RUNNER_MULTI_SOURCE` unset or not affirmative) and refuses any source whose
profile is not listed in `CODING_RUNNER_PROFILES` — so a mixed rollout fails with a legible
message rather than an `invalid job spec` from the Pod.

### OpenAPI parity (`parity_openapi`)

A parity job compares a ported **target** against one or more **origins**, using the OpenAPI
document each source carries at its root (`openapi.json`). Nothing is executed: the comparison
runs in-process in the runner, on the materialised trees, and no Pod command is planned.

```json
{"kind": "parity_openapi", "input": {
  "sources": [
    {"name": "target",   "profile": "rust",   "source": {"kind": "git", "url": "https://github.com/o/svc-rs", "ref": "<sha>"}},
    {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://github.com/o/svc-py", "ref": "<sha>"}}
  ],
  "parity": {"target": "target", "routes": [{"method": "GET", "path": "/api/jobs"}]}
}}
```

- `parity.target` names one of the job's sources (default `target`); every other source is an
  origin. At least two sources are required.
- `routes` (1–500) is the **slice form**: every named route must be declared by an origin, be
  present in the target with the same method and path, and be equal in parameters, request body
  and responses. A route the target declares that the slice did not name also fails.
- With `routes` empty the **union form** runs: every route the origins declare must be served by
  the target, equal as above. Target-only routes are reported (`extra`) and do not fail.

Equality is computed on shape: local `$ref`s are resolved first (an external `$ref` is a named
failure), and annotative keys are ignored (`description`, `summary`, `title`, `example`,
`examples`, `externalDocs`, `operationId`, `tags`, `deprecated`, `servers`, `security`,
`callbacks`, `x-*`). The two nullability spellings — 3.0's `nullable: true` /
`anyOf: [X, {"type": "null"}]` and 3.1's `type: [..., "null"]` — fold to the 3.1 union form,
because they admit exactly the same instances. `required`, `enum` and a union `type` compare as
sets; everything else compares verbatim, so one changed field fails at its JSON Pointer.

The result carries `parity` beside `checks`: `mode`, `counts` (`routes`, `equal`, `differ`,
`missing`, `extra`), one entry per route with its differences (`source`, `pointer`, `expected`,
`actual`), and `truncated`. The report states what was computed and adds no judgement; it is
capped at 96 KiB, and the counts always describe the whole comparison.

The worker runs up to `CODING_WORKER_CONCURRENCY` heavy jobs at once (default 4), and light ones beside
them (see "Tiers" in `docs/RUNBOOK.md`); all workers together never
claim more heavy jobs than that, and a job whose worker died still counts. Every claim carries
its own fencing token, so a slot that lost its lease can never heartbeat, complete, fail or
cancel the job a newer claim owns, and a slot that panics cannot leave its lease renewing;
shutdown drains every in-flight job. A job's Pod lives for that job's own deadline (the request
timeout plus five minutes of pull/exit slack), not a fixed 15 minutes, so a long check is not
killed mid-run. `CODING_RUNNER_PROFILES` (default `rust`) says which profiles the configured
runner image carries; a job naming any other profile is refused before a Pod is created.

A `test` or `check` job starts a **throwaway PostgreSQL 18 inside its own Pod** and exports
`TEST_DATABASE_URL`, the same DSN CI hands to the same harnesses. It starts immediately before
the test step (never during `fmt`/`clippy`); a `TEST_DATABASE_URL` already in the environment
wins. Beside it the job starts a **throwaway Redis** and exports `TEST_REDIS_URL` and `REDIS_URL`
(an exported one wins), plus a second private server exported as `TEST_REDIS_PRIVATE_URL` for a
test whose `FLUSHALL` must not touch its siblings. A server that is still not listening is exit
3, never a failed check: a dead database is not a verdict about your code. For the `python`
profile the test step also exports `DATABASE_URL` in the SQLAlchemy spelling
(`postgresql+psycopg://…`, the same server) and `REDIS_HOST`/`REDIS_PORT`, because the estate's
Python services read those names.

## Stack

Rust 1.101.0 (pinned in `rust-toolchain.toml` and both Dockerfiles' `ARG RUST_TOOLCHAIN`), edition
2024, axum 0.8, tokio, sqlx 0.9 (runtime queries only, PostgreSQL, embedded migrations), utoipa
+ utoipa-axum (OpenAPI), tracing (JSON logs), thiserror, serde.

## Layout

| path | what |
|---|---|
| `src/lib.rs` | router + OpenAPI; register every handler with `routes!` in `api_router()` |
| `src/routes/jobs.rs` | the job contract: create, status, read, cancel, events |
| `src/routes/sources.rs` | upload a working tree (`POST /api/sources`) and serve it to a Pod by token |
| `src/domain.rs` | the closed contract: `JobKind`, `JobInput`, `Source` (inline, git, upload) |
| `src/store.rs` | PostgreSQL access, tenant-scoped; the source reaper lives here |
| `src/worker.rs` | claim → execute → report, lease heartbeat, the reapers |
| `src/sandbox.rs` | one job Pod per job: manifest, create/reattach, state, logs, delete, reap |
| `src/runner/` | the in-Pod executor (`coding-runner`): source materialisation and closed plans |
| `src/source_archive.rs` | the gzip-tar packer and the hostile-input validator |
| `src/client/` | `coding check` (pack → upload → poll → verdict) and `coding hook install` |
| `src/tenant.rs` | `TenantId` extractor for the trusted `X-Tenant-Id` header |
| `src/config.rs` | env config: `DATABASE_URL`, `BIND_ADDR` (required, no default port), optional `DATABASE_MIGRATE_URL` and `CODING_SANDBOX_BIND_ADDR` |
| `src/sandbox_listener.rs` | the separate listener for job Pods: four routes, each checked with a per-job token |
| `src/routes/mcp.rs` | `POST /mcp` Streamable HTTP MCP endpoint (gated by `CODING_MCP_HTTP`) |
| `src/mcp/` | shared MCP protocol/tools plus the stdio adapter (`coding-mcp`) and HTTP transport (`http.rs`) |
| `migrations/` | `0001_init`, `0002_core` (jobs, events, workspaces), `0003_sources`, … `0013_mcp_http_state` (tenant-scoped HTTP MCP state) |
| `src/db.rs` | pool + `MIGRATOR` (`migrations/*.sql`, run at startup) |
| `src/error.rs` | `AppError` renders `{"detail": ...}` like FastAPI |
| `parity.toml`, `parity/` | parity contract with the Python source(s) |
| `images/runner-base/` | the toolchain base image: postgres:19, the pinned language toolchains (Rust, Python, JS, Go, C/C++, Java, C#), scanners, and Chromium plus ffmpeg/ffprobe for browser and film tests; no `coding-runner` |
| `images/runner/` | the thin per-merge job image: the digest-pinned base + the `coding-runner` binary |
| `Dockerfile` | the control-plane image |
| `web/` | SvelteKit 3 web console (`coding.nonagentic.ai`): login, jobs UI, BFF proxy, tests, Dockerfile |

## Run and test

```bash
<coding> serve                 # the HTTP API (also the default with no subcommand)
<coding> worker                # the job worker loop
<coding> check --url …         # the developer gate; needs no env, no DB
<coding> --print-openapi       # OpenAPI JSON on stdout; needs no env, no DB
DATABASE_URL=postgres://... BIND_ADDR=0.0.0.0:<port> <coding>
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test --locked             # DB test: TEST_DATABASE_URL / DATABASE_URL, else an
                                # ephemeral Docker postgres:18, else it fails (never skips)

# web console (web/, Node 26)
cd web && npm ci --registry=https://registry.npmjs.org/
npm run build && npm run test && npm run ci:verify   # plus lint/prettier check, prod audit
npx playwright install --with-deps chromium && npm run test:e2e
npx vite dev --host 127.0.0.1 --port 3410 --strictPort   # local dev; needs CODING_UPSTREAM,
                                # SESSION_SECRET (>=32 chars), KEYCLOAK_CLIENT_SECRET, ORIGIN,
                                # PUBLIC_KEYCLOAK_URL/REALM/CLIENT_ID
```

The web tests are PR-safe and fully mocked: the Playwright `webServer` runs a mock Keycloak on
`127.0.0.1:3412`, a Node stub upstream on `127.0.0.1:3411` (`CODING_UPSTREAM=http://127.0.0.1:3411`)
and waits for `/healthz`. The production container listens on `PORT=3000` (never port 8000),
healthchecks `/healthz`, and requires `ORIGIN`, `CODING_UPSTREAM`, `SESSION_SECRET` and
`KEYCLOAK_CLIENT_SECRET` plus the `PUBLIC_KEYCLOAK_*` values.

Migrations run at startup. Through a transaction-pooling PgBouncer, set `DATABASE_MIGRATE_URL`
to a direct PostgreSQL URL: sqlx's migrator holds a session-level advisory lock.

## CI

`.github/workflows/ci-public.yml` runs on GitHub-hosted runners: betterleaks secret scan, the
private-reference guard, `cargo fmt`, `cargo clippy -D warnings`, the full test suite against
PostgreSQL 18 and Redis service containers, doctests and `cargo audit`. The image job builds the
control-plane image and smokes `--version` / `--print-openapi`; it pushes to ghcr.io only when
the repository variable `PUBLISH_IMAGE=true`.

The job image (`images/runner/Dockerfile`) is the thin per-merge image on the digest-pinned toolchain base (`images/runner-base/Dockerfile`, rebuilt only on `images/runner-base/**` or `rust-toolchain.toml` changes); both use the same public bases.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Licensing

There is no licence gate in this service: it needs no licence key, token, or network call to
build, test or run. Every feature is available by default.
