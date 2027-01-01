# MCP access to coding — HTTP endpoint and `coding-mcp` stdio adapter

The coding service is reachable over MCP in two ways with the same tool surface:

- **Remote Streamable HTTP** — `POST https://api.nonagentic.ai/coding/mcp`, served by the
  `coding` service itself when `CODING_MCP_HTTP` is enabled. This is stateless and holds no
  journal on the caller's machine.
- **Local stdio** — `coding-mcp`, a local adapter binary that maps the same tools onto the
  service's HTTP API and keeps an append-only journal file. It is an HTTP client only, adds no
  service routes, needs no database, and stores **no repository content and no tokens**.

The licence-gated API base is `https://api.nonagentic.ai/coding` (unversioned routes:
`/api/<resource>`). A second subcommand, `coding mcp-hook`, is a fail-closed Claude Code
`PreToolUse` hook that allows only `mcp__coding__*` tool calls and denies built-in tools
(Bash, Read, Edit, Write, …) and every other MCP server.

**Authentication: MCP clients use licence bearer tokens.** Both
`POST https://api.nonagentic.ai/coding/mcp` and the `coding-mcp` stdio adapter send
`Authorization: Bearer <coding-licence-token>` (the stdio adapter takes it from `CODING_TOKEN`);
MCP clients are not required to use Keycloak. Keycloak login (portal realm, client `coding-web`)
gates only the browser console at `https://coding.nonagentic.ai`. The same licence bearer remains
the credential for the REST API, the CLI, CI (`CODING_GATE_TOKEN`), Claude Code/claude-fleet
skills and the git hooks.

## CLI catalog client (`coding actions` / `coding action`)

The `coding` binary also reaches the whole action catalog from the command line
(`src/client/actions.rs`, `src/main.rs`):

```bash
coding actions list [--group <g>] [--target <t>] [--json]
coding actions show <id> [--json]
coding action <id> [--input <file|-> | --<field> <value> ...] [--json] [--wait] [--confirm]
coding action <id> --help
```

- **Catalog browsing** — `coding actions list` fetches `GET /api/actions` and prints a table
  (`ID`, `GROUP`, `TARGET`, `DESTRUCTIVE`, `TITLE`), optionally filtered by `--group` and/or
  `--target` (case-insensitive; an unknown group or target is a usage error). `--json` prints
  the filtered catalog document. `coding actions show <id>` (or `coding action <id> --help`)
  prints one entry's metadata and typed fields; `--json` renders the entry JSON.
- **Invocation** — `coding action <id>` parses everything after the id:
  `--<field> <value>` flags map primitive catalog fields (`string`/`text`/`enum`/`path`/`ref`/
  `repo`/`file`/`symbol`/`snippet`, `integer`, `boolean` — a bare flag means true — and `list`
  whose item kind is `string`/`enum`/`integer`); complex fields (`source`, `edits`,
  `named_sources`, `test_cases`, object lists) are passed as a JSON object with
  `--input <file>` or `--input -` (stdin). The same field cannot be given both ways.
- **Build and submit** — the collected fields are validated and built server-side through
  `POST /api/actions/build` (`{action_id, fields}` -> `{method, path, body}`); the client checks
  that `path` is a relative `/api/…` path and sends the built request to its endpoint with the
  same tenant header and bearer. Destructive catalog entries refuse to execute without
  `--confirm` (usage exit 2, nothing built or sent).
- **Waiting** — `--wait` applies to `job`-target actions only (other targets are a usage
  error): after the job is created the client polls it to a terminal state (Ctrl-C asks the
  service to cancel it) and maps the verdict to the exit code. Without `--wait`, a job action
  prints the job id and created status (or the created job JSON with `--json`) and returns 0;
  non-job responses print as text or pretty JSON with `--json`.
- **Connection and auth** — every command accepts `--url` (falls back to `CODING_URL`),
  `--tenant` (falls back to `CODING_TENANT`, then `local`) and `--token` (falls back in order to
  `CODING_TOKEN`, `CODING_GATE_TOKEN`, then `git config coding.token`). The token is sent as
  `Authorization: Bearer …`.
- **Exit codes** — the client contract: `0` success, `1` a check failed, `2` usage, unknown
  action id, invalid/missing action fields, a build refusal or an unsupported job,
  `3` infrastructure, `130` interrupted.

`tests/cli_actions.rs` drives the CLI against a local fake HTTP server (list/show/help, build
and submit, job `--wait` polling, destructive confirmation, env-token auth, build/usage errors
and `--input -` stdin).

## Remote HTTP MCP (`https://api.nonagentic.ai/coding/mcp`)

The `coding` server mounts `POST /mcp` beside `/api/openapi.json` (raw JSON-RPC, not part of the
DTO OpenAPI document). It is exposed through the gateway as
`https://api.nonagentic.ai/coding/mcp`: the istio virtual service rewrites the `/coding/` prefix
to `/`, so `/coding/mcp` reaches the app as `/mcp`. The edge requires `Authorization: Bearer
<licence-token>` for the `coding` app (401 without a bearer, 403 for another app), strips any
client-supplied `X-Tenant-Id` and injects the trusted `X-Tenant-Id`; the service never reads the
bearer itself. The browser console's Keycloak session applies to browser requests only; an MCP
client needs no Keycloak session and presents its licence bearer token instead.

### Enablement

| variable | meaning |
|---|---|
| `CODING_MCP_HTTP` | Truthy (`1`, `true`, `yes` or `on`) enables `POST /mcp`; default off. When off, every method on `/mcp` returns **404** (checked before tenant extraction and body reading/limits, so an oversized body still gets 404). |
| `CODING_MCP_HTTP_URL` | Optional base URL the HTTP transport calls its own `/api/...` routes on. Default derived from `BIND_ADDR` (`http://127.0.0.1:{port}` for `0.0.0.0`/loopback, else `http://{ip}:{port}`, `http://[::1]:{port}` for `::`). |
| `CODING_MCP_POLL_MS` | Status poll interval, clamped 10..=5000 ms; default 500 ms. Advertised as `pollIntervalMs`. |
| `CODING_MCP_TASKS` | Truthy enables the SEP-2663 tasks extension; default off. |
| `CODING_MCP_TASK_TTL_MS` | Task TTL in ms, clamped 60 000..=31 536 000 000; default 7 days. |
| `CODING_MCP_TOOLS` | Default tool surface for this server: unset/`all` (full 377 tools: 52 fixed + 325 generated), `fixed` (the 52 fixed tools only), or a comma-separated list of `fixed`, action groups (`execution`, `analysis`, `security`, `github`, `workspace`, `contracts`, `testing`, `quality`, `sessions`, `packages`, `annotations`, `projects`, `dev_env` — 13 groups) and exact action tokens (`<action.id>` bare, e.g. `git.push`, or `action:<action.id>`). An unknown group or action id is a startup error. The per-request header `X-Coding-Mcp-Tools` (same grammar) overrides it for one request; a bad header is `400` `-32602`. |

The HTTP path never calls the stdio configuration path: it does not read `CODING_URL`,
`CODING_TENANT`, `CODING_TOKEN` or `CODING_MCP_JOURNAL`.

`X-Coding-Mcp-Tools` is the per-client knob: the full surface is 377 definitions (52 fixed +
325 generated, ~395 KB of compact JSON, about 99k tokens a client loads before it can call
anything), so a client that only needs the fixed workspace/edit/job tools sets
`CODING_MCP_TOOLS=fixed` (or the header) and gets the 52 fixed definitions instead (~38 KB,
about 9k tokens). The recommended Claude Code set is
`fixed,github,workspace,execution,sessions,dev_env`: 255 tools (~257 KB, about 64k tokens) —
the 52 fixed tools plus 203 generated tools: 191 `git.*`/`github.gateway.*`/`workspace.*`/
`job.*`/`session.*`/`dev_env.*` recipes (the `git.*` actions live in the `github` group;
`job.*` in `execution`) and 12 other `github`-group actions — `github.pr_*` (5), `github.issue*`
(3), `github.branch`, `github.compare`, `validation.pr` and `webhooks.list`. Add a group token
(`analysis`, `testing`, `contracts`, `security`, `packages`, `quality`, `annotations`,
`projects`) when a session needs it. A tool outside the filter is neither listed nor callable
(`unsupported`: `tool "<name>" is not exposed by this server`).

Exact action tokens (`<action.id>`, or `action:<action.id>`) select single catalog actions
beside `fixed` and group tokens: `fixed,git.commit,action:git.push` lists the 52 fixed tools
plus `coding_action_git_commit` and `coding_action_git_push` (54 tools). The minimal set for the
`coding-unit` flow is
`fixed,action:git.commit,action:git.push,action:git.merge,action:git.fetch,action:git.branch,action:git.continue,action:git.abort,action:git.status`
— 52 fixed tools plus 8 generated actions (60 tools). `job_submit`/`job_wait` and `github_call`
(all gateway ops: `pulls_create`, `pulls_checks`, `pulls_merge`, `pulls_merge_queue_enqueue`,
`branches_create`, ...) are fixed tools, so no other action token is needed. An unknown action
id is refused `-32602` on HTTP or a startup/connection error on stdio, like an unknown group.

### Transport

- **Method** — only `POST` is served. `GET`, `DELETE` and `OPTIONS` return **405** with
  `Allow: POST`; there is no SSE stream and no session DELETE.
- **Headers** — `Content-Type` must be `application/json` (else **415**). `Accept` must include
  `application/json` or `*/*` (absent is accepted; `text/event-stream` alone is **406**).
  Responses are always `Content-Type: application/json`. Bodies are capped at 50 MiB (**413**:
the 48 MiB workspace request cap plus 2 MiB of JSON-RPC envelope slack).
- **Build identity** — every `/mcp` response (success and every error, including the disabled
  404 and the 405) carries `x-coding-build: <version> build <stamp>` — the same string
  `coding --version` prints, e.g. `0.1.0 build a1b2c3d4e5f6`. The stamp is the 12-character
  commit sha (`-dirty` on an unclean checkout, `unknown` when the build carried no git metadata
  and no `GIT_SHA` build arg). `serverInfo.version` on `initialize` and
  `_meta["io.modelcontextprotocol/serverInfo"].version` on `server/discover` carry the same
  string. `GET /health` and `GET /api/health` report it as JSON:
  `{"status":"ok","version":"0.1.0","build":"a1b2c3d4e5f6"}`.
- **JSON-RPC mapping** — a request with an `id` returns **200** with a JSON-RPC result or error
  (`-32601` unknown method, `-32602` bad params/task not found, `-32021` missing capability,
  `-32022` unsupported protocol version); all JSON-RPC errors are 200 with the same bodies as
  stdio. Notifications (no `id`, including `notifications/initialized` and
  `notifications/cancelled`) return **202** empty and are discarded. Malformed JSON (`-32700`),
  a batch array (`-32600` "batch requests are not supported"), a non-object, a wrong `jsonrpc`,
  or a JSON object with no `id` and no `method` returns **400** with that JSON-RPC error
  (`-32600`).
- **Stateless** — no `Mcp-Session-Id` is issued or read (a client-supplied one is ignored).
  `initialize` is pure: its session is not stored, and every subsequent request repeats the
  protocol version and client capabilities in `params._meta`.
- **Protocol versions** — `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` and
  `2026-07-28` are served, `2026-07-28` being the latest. `initialize` echoes a supported
  requested version; a revision it does not serve — or none at all — is answered with the highest
  served revision strictly below `2026-07-28`, never with the latest. That boundary is the
  legacy/modern split: a client proposing an unknown revision is a legacy peer and rejects a
  modern-only answer, so the fallback stays legacy-era. `MCP-Protocol-Version` if present must be
  supported (else 400 `-32022` UnsupportedProtocolVersionError with
  `data: {"supported": [...], "requested": "..."}`); on `initialize` a present header must match
  `params.protocolVersion` (else 400). For a non-initialize request the version comes from
  `params._meta["io.modelcontextprotocol/protocolVersion"]`, else the header, else
  `"2025-03-26"`; a `_meta`/header mismatch is 400 `-32600`, an unsupported version is 400
  `-32022`. `Mcp-Method` and `Mcp-Name` are accepted and ignored. `server/discover` is
  implemented: it returns a `DiscoverResult` carrying `supportedVersions`, `capabilities`, and
  `_meta["io.modelcontextprotocol/serverInfo"]`, or `-32022` when the requested version is not
  served — the spec-recognised error that identifies the server as modern.

### Tasks extension over HTTP

A task-capable call repeats these signals on every non-initialize request:

- `params._meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"`;
- `params._meta["io.modelcontextprotocol/clientCapabilities"] = {"extensions":
  {"io.modelcontextprotocol/tasks": {}}}`;
- header `MCP-Protocol-Version: 2026-07-28`.

With `CODING_MCP_TASKS` on and those present, the request builds a `Session` with
`task_capable = true` for that request only: `tools/call` on a task-augmentable tool returns a
SEP-2663 task handle (`resultType: "task"`, `taskId` = the coding job id) and `tasks/get` /
`tasks/cancel` work. Without the extension capability the task methods answer `-32021`
`Missing required client capability`; with tasks disabled server-side they answer `-32601`.
Legacy requests (no `_meta`, no header) negotiate `2025-03-26` and run synchronously only. The
task table, status mapping, TTL and error classes are identical to the stdio adapter below.

### State and tools

Tool execution runs in HTTP mode with a Postgres-backed state store
(`migrations/0013_mcp_http_state.sql`) — no session affinity and no local files. Every query is
scoped by tenant; the tables are `mcp_aliases`, `mcp_current_workspaces`,
`mcp_workspace_revisions`, `mcp_deleted_workspaces`, `mcp_jobs`, `mcp_idempotency` and
`mcp_tasks`, and store identifiers only (no repository content, no tokens). Task creation is
idempotent through primary keys and two replicas share the same rows.

Requests loop back to the service's own listener at `POST {base_url}/api/...` with only
`x-tenant-id: <inbound tenant>` — no `Authorization`, cookies or other inbound headers are
forwarded, and the tenant matches the inbound request. Cross-tenant or unknown tasks return the
same `-32602 "task not found"`. The service never reads, logs, stores or forwards the
`Authorization` header and logs no request/response bodies. The tool list, names, arguments and
error classes are the same as the stdio adapter (`coding-mcp`); see [Tool surface](#tool-surface)
and [Error classes](#error-classes).

`tests/http_mcp.rs` drives a real listener against PostgreSQL and covers initialize, tools/list,
synchronous calls, task handles, `tasks/get`/`tasks/cancel`, tenant isolation, the `405`/`406`/
`413`/`415` validation cases (including an oversized >50 MiB body returning 413), invalid JSON-RPC
objects returning 400, HTTP rejection of local-filesystem sources, protocol version checks,
two-replica shared state and the disabled-flag 404 (including an oversized body).

## Build

`coding-mcp` is a binary in this crate:

```bash
cargo build --release --bin coding-mcp
cargo build --release --bin coding
```

## Environment

These variables configure the local `coding-mcp` stdio adapter; the HTTP endpoint uses the
variables in [Enablement](#enablement) above.

| variable | meaning |
|---|---|
| `CODING_URL` | Required. Base URL of the coding service (e.g. `http://127.0.0.1:8687` or `https://coding.example`). |
| `CODING_TENANT` | Sent as `X-Tenant-Id`; default `local`. |
| `CODING_TOKEN` | Optional licence bearer sent as `Authorization: Bearer …`. Never written to the journal or logs. |
| `CODING_MCP_JOURNAL` | Optional journal path. Default `$XDG_STATE_HOME/coding-mcp/journal.ndjson`, then `$HOME/.local/state/coding-mcp/journal.ndjson`. |
| `CODING_MCP_POLL_MS` | Optional status poll interval for `job_wait`/run helpers, clamped 10..=5000 ms; default 500 ms. Also advertised as `pollIntervalMs` for MCP tasks. |
| `CODING_MCP_TASKS` | Optional. Truthy (case-insensitive `1`, `true`, `yes` or `on`) enables the SEP-2663 MCP tasks extension; default off. |
| `CODING_MCP_TASK_TTL_MS` | Optional task TTL in milliseconds, clamped 60 000..=31 536 000 000; default `604800000` (7 days). Advertised as `ttlMs`; expiry is keyed on terminal `finished_at + ttlMs`. |
| `CODING_MCP_TOOLS` | Optional tool surface: unset/`all` (full surface), `fixed` (the 52 fixed tools only), or comma-separated `fixed`, action-group and exact action tokens (`<id>` / `action:<id>`, see the HTTP section). An unknown token refuses the connection. |

## Journal

The journal is an **append-only** newline-delimited JSON file. Each append takes an in-process
mutex, an exclusive advisory file lock and `fsync` (`File::sync_all`) before releasing it, so
concurrent `coding-mcp` processes on one host cannot interleave records or lose a line.

It records only:

- workspace aliases (`alias` → workspace id) and the current workspace;
- known workspace revisions;
- submitted job ids with kind, workspace id and recorded revision;
- idempotency keys and the action they came from;
- tenant-scoped task records `{task_id, tenant, tool, created_at, ttl_ms, snapshot?}` for
  task-augmented calls (no tokens or file/repo content).

It never writes repository file content, tool arguments with file text, or `CODING_TOKEN`.

## Tool surface

All tool names are exposed under the MCP server name `coding`, so Claude Code sees them as
`mcp__coding__<tool>`. `tools/list` returns the fixed tools documented below plus one generated
tool per action in `GET /api/actions`; both transports serve the same list.

A `ToolFilter` (`src/mcp/filter.rs`) narrows that list and the callable set: `CODING_MCP_TOOLS`
sets the default for the server/adapter (`all`, `fixed`, action-group tokens and exact action
tokens `<id>`/`action:<id>`) and the HTTP header `X-Coding-Mcp-Tools` overrides it per request.
A filtered-out tool is absent from `tools/list` and refused by `tools/call` before any request
is sent.

### Catalog-generated tools

Every action in the static action catalog (`src/action_catalog/`) becomes an MCP tool
(`src/mcp/actions.rs`, appended to `tools::definitions()`):

- **Name** — `coding_action_<id>` where dots in the action id become underscores, so `job.test`
  is `coding_action_job_test` and `github.gateway.issues_create` is
  `coding_action_github_gateway_issues_create`. The tool `title` is the catalog title; the
  description names the action id, its execution target (`job`, `github`, `workspace` or
  `session`) and adds a destructive-confirmation note when the entry is marked destructive.
- **Input schema** — generated from the entry's typed field descriptors: `string`, `text`,
  `path`, `ref`, `repo`, `file`, `symbol` and `snippet` fields are strings (`maxLength`/`pattern`
  when set), `enum` is a string enum, `integer` carries `minimum`/`maximum`, `boolean` is a
  boolean, `list` is an array (`items` typed; `maxItems` when set), `edits` is an array of typed
  `EditOp` objects, `test_cases` is an array of record-case objects
  (`{name, status, duration_ms?, message?}`), `named_sources` is an array of objects, and
  `source` is an object. Declared defaults are included; `required` lists required fields;
  `additionalProperties` is `false`.
- **Execution** — a call validates arguments through the entry's typed request builder (the same
  builder as `POST /api/actions/build`; unknown, missing, mistyped or out-of-range values fail
  with class `invalid_argument`), then executes the produced request against the coding API via
  the transport's `Context.post`. Only `POST` requests are supported. Auth and tenancy are the
  transport's own: stdio uses `CODING_URL`, `CODING_TENANT` and optional `CODING_TOKEN`; HTTP
  loops back to the service's own listener with only the inbound `x-tenant-id`.
- **Synchronous** — catalog-generated tools are not task-augmentable; they carry no
  `execution.taskSupport` and always return the normal `CallToolResult` (the SEP-2663 task
  helpers apply to the fixed job-backed tools only). The tool covers the catalog's action groups:
  job kinds (`job.<kind>`), analyze families, security/dependencies, GitHub legacy and gateway
  operations, workspace routes and edit ops, git, contracts (`contract.<mode>`, `contract.scan`,
  `contract.capabilities`), testing, quality, sessions, packages, annotations/evidence,
  validation/analysis (including the claim-verification actions `validation.file_reference`,
  `validation.function_reference`, `validation.class_reference`,
  `validation.function_consistency`, `validation.class_consistency`,
  `validation.module_consistency` and `validation.code`; `validation.snippet`/`snippets` accept
  an optional workspace `id` for static import binding; `validation.code` with
  `validation_type: "tests"` reports the tests in one file, or the scenarios in one `.feature` file, that cannot fail, without
  a job),
  projects and `webhooks.list`.
  `POST /api/webhooks/github` is a
  GitHub-to-server signed callback and is deliberately not catalogued (no `webhooks.github.receive`
  tool).
- **Local filesystem** — no catalog tool reads the server's local filesystem. Only the
  stdio-only fixed tools `source_upload` and `workspace_open` with `from.kind: "local"` do (see
  [Local source upload](#local-source-upload)); over HTTP they fail with class `unsupported`.

### Resources

`initialize` advertises `resources: {"listChanged": false, "subscribe": false}`. The server
exposes no static resources: `resources/list` returns `resources: []` together with the four
bounded templates, and `resources/templates/list` returns the same four templates. All are
read-only projections of bounded coding API routes and use the transport's normal auth and
tenant path:

| URI template | reads | backing route |
|---|---|---|
| `coding://jobs/{id}/result` | job status, timings and typed result JSON | `POST /api/jobs/status` |
| `coding://workspaces/{workspace_id}/file/{+path}` | one workspace file's text, optional `?start_line=&end_line=` | `POST /api/workspaces/read` |
| `coding://workspaces/{workspace_id}/graph` | deterministic code graph (`coding.graph/1`) | `POST /api/workspaces/graph` |
| `coding://projects/{project_id}/graph` | combined multi-repo project graph | `POST /api/projects/graph` |

`{+path}` is percent-decoded before the read request; only `start_line` and `end_line` query
parameters are accepted. `resources/read` returns
`contents: [{uri, mimeType: "application/json", text: <serialized JSON>}]`; an unknown or
malformed URI is `-32602` with class `invalid_argument`. Serialized text is capped at 256 KiB:
a larger route response is replaced by a valid JSON summary carrying `truncated: true`,
`byte_limit`, `original_bytes`, `keys`/`key_count` and a UTF-8-safe `preview`, never cut
mid-document. Resources read no local filesystem.

### Workspaces

| tool | coding route |
|---|---|
| `workspace_open` | `POST /api/workspaces` (empty/upload/git; `local` is stdio-only; records alias, current workspace, revision; optional `wait_seconds` polls readiness) |
| `source_upload` | `POST /api/sources` (packs a local working tree confined under the MCP server cwd as a gzip tar, at most 256 MiB; stdio-only; returns `id`, `sha256`, `bytes`, `files`) |
| `workspace_use` | `POST /api/workspaces/status` then selects the current workspace |
| `workspace_import` | `POST /api/workspaces/import` (pinned `expected_revision`, `Idempotency-Key`; optional `wait_seconds` polls readiness) |
| `workspace_status` | `POST /api/workspaces/status` |
| `workspace_list` | `POST /api/workspaces/list` |
| `workspace_delete` | `POST /api/workspaces/delete` (marks the workspace deleted in the journal) |
| `workspace_restore` | `POST /api/workspaces/restore` (pinned `expected_revision`) |
| `workspace_diff` | `POST /api/workspaces/diff` |
| `workspace_revisions` | `POST /api/workspaces/revisions` |
| `workspace_checkpoint` | `POST /api/workspaces/checkpoint` |
| `workspace_blob` | `POST /api/workspaces/blob` (base64 byte range; optional `revision` for historical bytes) |
| `github_call` | `POST /api/github` (typed gateway op + fields; bounded diff ops `commits_files`, `pulls_files`, `pulls_commits_list`, `commits_compare`) |
| `workspace_graph` | `POST /api/workspaces/graph` (code graph + optional analyses) |
| `workspace_architecture` | `POST /api/workspaces/architecture` (architecture bundle) |
| `workspace_diagrams` | `POST /api/workspaces/diagrams` (class/package/component/sequence/er/use_case → conveyor-uml/mermaid/plantuml/dot) |
| `workspace_traceability` | `POST /api/workspaces/traceability` (Gherkin scenarios + artifact anchors + conformance gaps) |
| `workspace_impact` | `POST /api/workspaces/impact` (affected symbols/components/routes/tests/scenarios for changed paths) |
| `workspace_redundancy` | `POST /api/workspaces/redundancy` (structural redundancy candidates: symbol signatures, component dependency/route sets, Gherkin step shingles; candidates only, not semantic equivalence) |

`workspace_open` and `workspace_import` accept `read_only: true`; `/api/workspaces/status`
returns the workspace's `roots[]` with each root's origin and `read_only` flag. A mutation under
a protected root fails with class `path_protected` (see error classes below).

`workspace_open` and `workspace_import` also accept an optional `wait_seconds` (1..=90,
clamped to stay under the ~100 s HTTP edge timeout; omitted or `0` keeps the immediate
response). Only a response whose state is `creating` is polled; a synchronous open/import
response (no `state`, e.g. an upload import carrying its own `skipped`) or a `ready`/`failed`
response is returned unchanged, so its `skipped` is never replaced by a stale
`ingest.skipped`. When polling, the tool polls `/api/workspaces/status` until `ready` or
`failed` or the deadline and returns the final status — `state`, `error_code`/`error_message`,
`ingest` (progress and `skipped`), `revision`, with `skipped` mirrored at top level and the
route's own fields kept. If the deadline expires while still `creating`, the last observed
status is returned with `wait_timed_out: true`; that is a normal result, not a
`workspace_not_ready` error.

Git-sourced `workspace_open` and `workspace_import` answer immediately with `state: "creating"`
(the initial response's `skipped` is `[]`); `workspace_status` reports `state`, `error_code`,
`error_message` and `ingest` (`kind`, `state`, `files_done`, `bytes_done`, and the tarball
stream's `skipped` entries once streaming finished; `skipped` is always an array, `[]` when
nothing was skipped or before streaming finishes). While a workspace is `creating` or `failed`,
workspace operations except status, list and delete answer `409 workspace_not_ready`, class
`conflict_content`, retryable with `details.retry_after_seconds: 5`. A recovery sweeper re-drives
interrupted ingests (60-minute lease) and fails orphaned creating workspaces.

A `workspace` argument accepts an alias from the journal or a workspace id; omitted, it uses
the current workspace.

### Local source upload

`source_upload` takes an optional `dir` (default `"."`) relative to the MCP server's process
cwd and packs that local git working tree with the same worktree collector as the `coding`
CLI (`src/client/pack.rs`: tracked plus untracked-not-ignored files, secret-shaped paths and
irregular entries skipped). The gzip tar is sent to `POST /api/sources` with
`content-type: application/gzip`; the existing 256 MiB compressed-archive cap applies (a larger
tree fails with class `limit`) and the service returns `{id, sha256, bytes, files}`.

The requested path is canonicalised before packing: any path resolving outside the MCP
server's cwd (`..`, an absolute path elsewhere, or a symlink escaping it) is refused with
`invalid_argument` before any upload. If `dir` is a subdirectory of a git repository, only
files under that subdirectory are packed, re-rooted at `dir`.

`workspace_open` accepts `from: {"kind": "local", "dir": "."}`: it performs the same local
upload and then opens the workspace from `{"kind": "upload", "id": <source id>}`. To upload
once and reference the source from several jobs, call `source_upload` and pass
`{"kind": "upload", "id": ...}` explicitly.

Local working-tree sources are **stdio-only**. The remote HTTP transport has no caller working
tree and serves remote tenants, so HTTP `tools/call` on `source_upload`, or on `workspace_open`
with `from.kind: "local"`, fails with class `unsupported` before any file is read; use a git or
uploaded source over HTTP instead.

### GitHub gateway (`github_call`)

`github_call` forwards `{op, repo, ...}` to `POST /api/github`. Its `op` schema is the closed
`GithubOp` enum. Reads (repository on `CODING_SOURCE_REPOS`): issues, branches, commits, pulls,
Actions runs, workflows, `repos_get` and `repos_list`. Writes need `CODING_OUTPUT_REPOS`;
`pulls_merge` and workflow control need `CODING_GITHUB_ADMIN_REPOS`.

For PR/commit analysis without bash the gateway exposes bounded reads:

| op | what it returns |
|---|---|
| `commits_get` | raw GitHub commit (metadata plus GitHub's raw `files`) |
| `commits_files` | `{repo, sha, files[], total_files, truncated}` for one commit; each file has `filename/status/additions/deletions/changes/previous_filename/patch/patch_truncated` |
| `pulls_get` | raw GitHub pull request |
| `pulls_files` | `{repo, pull_number, files[], truncated}` for one PR (bounded projection of the files endpoint) |
| `pulls_list_files` | raw paged GitHub files array (existing pass-through) |
| `pulls_commits_list` | `{repo, pull_number, commits[], page, per_page, next, truncated}`; commits carry `sha/message/author/author_login/date/parents/html_url` |
| `commits_compare` | `{repo, base, head, status, ahead_by, behind_by, total_commits, commits[], files[], truncated}` with bounded commits, files and patches |

Patch text is capped at 4 KiB per file and 128 KiB per response, file and commit lists at 100
entries, and commit messages at 4 KiB; anything clipped sets `patch_truncated` and/or
`truncated`. `pulls_files` fetches at most one 100-file page plus one probe request to set
`truncated` accurately.

To read a CI failure without `gh`:

| op | what it does |
|---|---|
| `actions_runs_jobs_get` | a run's jobs and steps with their status and conclusion |
| `actions_job_logs` | one job's log as text: the newest `tail_lines` (default 200, at most 2,000), or the lines matching `pattern` (literal, or `regex: true`) with `context_lines`. The pattern searches the whole log. `max_bytes` caps the text (default 64 KiB, at most 512 KiB); `omitted_lines`, `shortened_lines` and `scan_truncated` say what is missing |
| `actions_artifact_download` | one part of an artifact's zip archive as base64; continue at `next_offset` |
| `actions_artifact_file_get` | without `path` the artifact's file list, with `path` one file as text or base64, from `offset` |
| `actions_artifact_extract` | writes one file of an artifact into `workspace_id`, at `workspace_path` or at `path` |
| `actions_runs_rerun_failed` | re-runs only the failed jobs and their dependents (admin allowlist) |

Job logs are redacted before the pattern is applied: private-key blocks, `Authorization` values,
passwords in URLs, and tokens of known shapes (GitHub, npm, AWS, Slack, `sk-` keys, JWTs). A secret
of an unknown shape that GitHub did not mask is not recognised. **`actions_runs_logs` returns
GitHub's archive as it is, without this redaction: read logs with `actions_job_logs`.** The file operations accept archives up to 32 MiB and files up to
16 MiB, and refuse symbolic links, encrypted entries, duplicate names and paths that escape.

To manage issues, pull requests and projects:

| op | what it does |
|---|---|
| `code_search` | code search inside `repo`. Words, quoted phrases and the qualifiers `extension:`, `filename:`, `in:`, `language:`, `path:` and `size:` are accepted; quote text that contains a colon or parentheses, such as `"std::fs"`. Everything else is refused as for `issues_search` |
| `issues_search`, `pulls_search` | text search inside `repo`. Words, quoted phrases and narrowing qualifiers (`is:open`, `label:`, `author:`, `in:title`, ...) are accepted. `repo:`, `org:`, `user:`, `OR`, `NOT` and parentheses are refused, and an item of another repository is dropped. In all three searches `total_count` is null when the page has no match, or when GitHub returned an item of another repository |
| `issues_sub_issues_list`, `issues_sub_issues_add`, `issues_sub_issues_remove` | an issue's children, by `sub_issue_number` in the same repository; the list leaves out children in other repositories |
| `projects_items_list` | items of the Projects v2 project `project_number` (owned by the owner of `repo`) that are in `repo`, with their field values; optionally only those where `project_field` has `project_value` |
| `projects_item_field_set` | sets a single-select field, such as Status, of an `issue_number` or `pull_number` that is already on the project |
| `issues_comments_list` | the conversation comments of an issue or pull request (`issue_number` takes either), oldest first, 30 a page by default. Continue at `next`; it is null on the last page. `body_truncated` marks a body cut by the 256 KiB bound of an answer: ask with a smaller `per_page` |
| `issues_comment_edit`, `issues_comment_delete` | changes a conversation comment that this GitHub App wrote; any other author's comment is refused |

Issue operations stay in `repo`: an issue that was transferred to another repository answers
`github_not_found`, and an issue document leaves out a parent in another repository and GitHub's
sub-issue totals, which count children in every repository.

In pull requests, workflow runs and check runs, `head.repo`, `base.repo` and `head_repository` are
null for a repository that is neither `repo` nor on the source allowlist, such as a fork, and for a
deleted fork. The refs and SHAs stay.

The project operations need the GitHub App's organization permission "Projects": read to list, read
and write to set a field. Without it they answer `github_not_found` or `github_permission_denied`
and name the permission.

### Files

| tool | coding route |
|---|---|
| `list_files` | `POST /api/workspaces/tree` |
| `grep` | `POST /api/workspaces/search` |
| `read_file` | `POST /api/workspaces/read` (optional `revision` for historical bytes) |
| `symbols` | `POST /api/workspaces/symbols` |
| `write`, `edit`, `apply`, `patch`, `move`, `delete` | `POST /api/workspaces/apply` (one atomic ops batch) |

`grep` covers every text file of the workspace when its result has `complete: true`. Otherwise
`incomplete_reason` says why it stopped: `max_results`, `time_budget`, `database_timeout`, `busy`
or `line_too_long`. When there is a `next_cursor`, repeating the same call with `cursor` set to it
continues at the line it stopped at, on the same revision; `files_remaining` counts the files that
are not finished. A narrower `path_prefix` or `include` also helps. `line_too_long` has no cursor:
`lines_skipped` lines are too long to match this regular expression against, and a literal search
covers them.

`read_file` and `workspace_blob` accept an optional `revision` to read the workspace's files as
recorded at that historical revision (omitted reads the current tree; an unknown revision is
`not_found`, a negative revision `invalid_argument`). The bulk download
`POST /api/workspaces/archive` (`{id, revision?}`) streams the whole tree or a recorded revision
as a reproducible gzip tar (`x-workspace-revision`, `x-workspace-files` headers); it is an
HTTP-only binary route, not a catalog action or MCP tool (generated tools execute JSON actions).
Every mutation pins `expected_revision`:
the argument if given, else the journal's known revision for that workspace, else the
workspace's current revision fetched once from `/api/workspaces/status`. The successful
response revision is recorded. Each mutation also gets
a deterministic `Idempotency-Key` (unless the caller supplies one) recorded in the journal.

### Workspace git

The workspace git routes are catalog actions (`git.status` … `git.push`), also exposed as generated
tools. To keep a branch in sync with GitHub:

1. `git.fetch` `{repo, ref: "main", branch: "origin-main"}` stores the real commit in a branch of
   its own. The branch being worked on does not change, and `status.dirty` describes its files.
2. `git.merge` `{from: "origin-main"}` brings it in. The merge commit has the upstream commit as a
   parent. `git.rebase` `{onto: "origin-main"}` replays the branch's commits instead; use it only
   for commits that were never pushed.
3. On `409 merge_conflict`, `details.conflicts` lists the files. Edit them with the normal file
   tools, then call `git.continue`, or `git.abort` to go back.
4. `git.push`. It is refused with `non_fast_forward` when the remote branch has commits this branch
   does not contain: fetch that branch and merge it the same way. Do not rebase then: that can drop
   commits of the remote branch, such as the marker that claims a lane. A push never forces.

`git.branch` `switch` checks a branch out: the workspace gets that branch's files, and
uncommitted edits block it (`workspace_git_dirty`) unless both branches have the same files. Merge
and rebase work on the checked-out branch only (`branch_not_checked_out`). During a merge or rebase
no restore is possible, with or without `paths` (`operation_in_progress`).

GitHub has no compare-and-swap for refs. A push or delivery reads the branch head and then asks for a
fast-forward, so a new commit by someone else in between is refused. A reset or deletion of the
branch in that short time cannot be noticed.

Ref names follow `git check-ref-format`: names such as `./main` or `a.lock/b`, and names with a
percent-encoded character, are refused.

These refusals protect work that the workspace does not have. Nothing is written when one occurs:

| code | meaning and way out |
|---|---|
| `operation_in_progress` | a merge or rebase is unfinished: `git.continue` or `git.abort` first |
| `commit_undoes_upstream` | the files are older than the branch, for example after a restore: switch to the branch or restore its head revision |
| `conflict_files_replaced` | the files no longer continue the conflicted ones: `git.abort`, then start the merge or rebase again |
| `unresolved_conflict` | the files or revision come from a merge or rebase that was not finished: use a revision from before it |
| `remote_branch_rewound`, `output_branch_rewound` | somebody removed commits from the remote branch, or deleted it, and this workspace still has them: find out why before publishing again |
| `branch_moved` | another request changed the branch at the same time: read `git.status` and repeat |
| `workspace_import_incomplete` | GitHub's archive did not hold the exact files of the commit (submodules, `export-ignore`, `export-subst`, skipped files): change this repository from a git clone |
| `workspace_import_unverified` | the import could not be compared with GitHub yet: try again, or open a new workspace |

`workspace_open` and `workspace_status` already show the last two as `import_check`, and
`workspace_open` returns the `skipped` entries, so read them before starting work.

`git.commit` accepts `committer` and `trailers`; sign off with
`trailers: ["Signed-off-by: Name <email>"]`. `git.diff` accepts `paths`.

### Jobs

| tool | coding route |
|---|---|
| `job_submit` | `POST /api/jobs` (any accepted job kind; records job id, workspace and revision) |
| `job_wait` | `POST /api/jobs/status` bounded polling, at most 45 s (larger `wait_seconds` are clamped) |
| `job_status` | `POST /api/jobs/status` |
| `job_events` | `POST /api/jobs/events` |
| `job_cancel` | `POST /api/jobs/cancel` |
| `jobs_list` | `POST /api/jobs/list` (newest first, keyset cursor, optional `kind`/`status`/`workspace`) |
| `job_files_list` | `POST /api/jobs/files` (paged stored changed-file artifacts) |
| `job_artifact` | `POST /api/jobs/artifacts` (complete stored report artifact JSON; `kind` defaults to `duplication_report`) |
| `job_apply_files` | `POST /api/jobs/status` → one pinned `POST /api/workspaces/apply` with the verified `result.files[]`, or with `job` for a set stored as an artifact |

Gate/test run helpers pass `no_fail_fast`, `partition` and `test_threads` (Rust suites),
`skip_doc_tests`, `test_filter`, `coverage`, `list_tests` and `race`
through to `input.options` (the coding service validates kind/profile rules: `coverage`/`list_tests`
are `test` only, `race` is Go `test` only, `list_tests` and `test_filter` refuse profiles without
a supporting runner plan; `options` remains an arbitrary object pass-through too). `run_report`
and `run_upgrade` do not run a gate or test plan, so those option keys are refused with
`invalid_argument` rather than silently ignored.

On a large Rust workspace, pass `packages` (and `features`, or `test_targets` for `run_test`) to
`run_test`, `run_lint`, `run_check` and `run_build`: only those packages are built, while
`test_filter` alone still builds everything. `root` runs the gate in one member directory instead,
without the dependency cache. Either way crates that depend on the selection are not tested, and
`result.build_scope` says so. A package must be a workspace member, not a dependency, and a feature
must belong to a selected package; anything else is refused with close matches. When
`capabilities` reports `runner_capabilities.build_selection: false`, these arguments are refused
at once (`unsupported`). A gate on a tree without the profile's marker file is refused at once
(`profile_marker_missing`, with the profiles and directories that would work), and so is a stale
revision pin (`conflict_revision`). Edits made after a gate was submitted do not affect it.
`job_wait`, `job_status`, `job_events` and `job_cancel` are the compatibility polling path for
clients that do not negotiate MCP tasks (see [MCP tasks](#mcp-tasks-sep-2663) below); they stay
supported.
`job_wait` returns a terminal job; a job still queued/running at the deadline is returned with
`wait_timed_out: true`. `job_submit` accepts every job kind the coding service accepts,
including `command` (bounded allowlisted argv), `github` (PR feedback loop) and the
worker-side code-intelligence batch kinds `graph`, `diagram`, `architecture`, `traceability`,
`impact` and `redundancy` (no Pod; options in `input.intelligence` — `path_prefix`/`include`/
`exclude`/`languages` plus `analyses`, `diagrams`, `anchors`, `paths`, `include_workspace_diff`;
the result document matches the corresponding workspace route, with `status` and, for a
workspace source, `workspaces` added). `workspace_graph`, `workspace_architecture`,
`workspace_diagrams`, `workspace_traceability`, `workspace_impact` and `workspace_redundancy`
remain the direct route-backed tools for a workspace snapshot. The adapter's journal remains the job index for `job_apply_files` revision
snapshots.

Run helpers submit a job against the current/named workspace and wait bounded to 45 s:

`run_check`, `run_test`, `run_lint`, `run_build`, `run_format`, `run_lock`, `run_evaluate`,
`run_scan`, `run_analyze`, `run_upgrade`, `run_report`, `run_parity`.

`run_evaluate` sends `input.evaluate.changes`, `kind`, `profile` and a pinned
`expected_revision`. `run_upgrade` sends `input.upgrade {apply?, packages?, mode?, ecosystem?}`: `ecosystem`
(`rust`, `python`, `javascript`, `go`) limits the job to that ecosystem and is `unsupported` when
its files are not at the project root; without it one ecosystem is detected from the root. `mode`
defaults to `in_range`, which refreshes the lockfile within the manifests' constraints;
`mode: "latest"` (aliases `all` and `major`) bumps every outdated direct dependency to its newest
stable release, rewriting the manifest version constraints to that release and refreshing the
lockfile, and returns the outdated list as `findings` beside the changed files. `mode: "latest"`
is implemented for Rust (`Cargo.lock`), Python (`uv.lock`), JavaScript/TypeScript
(`package-lock.json`/`pnpm-lock.yaml`/`bun.lock`) and Go (`go.mod`) trees; C/C++, Java and C#
answer `unsupported` with a reason (their images have no allowlisted outdated/update task). C
trees have no package manager/lockfile in the runner image. `run_report`
selects a report kind via `report` (or `kind`): `crate_map`, `sbom`, `image_scan`
(`image` argument), `repo_tree`/`repo_file` (`read` argument), `scan` or `analyze`.
`run_parity` submits `kind` `parity_schema` or `parity_behaviour` (also `parity_openapi`) with
`sources` (or `source`/`workspace`), `parity`, and optional `schema`/`behaviour`/`target`
arguments, then waits bounded to 45 s. `parity_perf` remains unsupported and is refused early
with class `unsupported`.

`job_apply_files` is the mutating-job write-back: it looks up the journal-recorded job snapshot,
refuses a missing/mismatched snapshot with `stale_snapshot` (also when the result's
`workspaces[]` revision differs from the recorded one), decodes each `gzip+base64` file,
verifies its declared `size`/`sha256`, and sends **one** atomic `POST /api/workspaces/apply`
with `expected_revision` equal to the recorded revision. A server `revision_conflict` is
returned as `conflict_revision` with no retry. When the result has a `files_artifact` or
`deleted_files`, the apply names the job instead and the server verifies and applies the stored set
in one transaction; the answer is then `{id, revision, applied, deleted}`. `ignored_changes` in the
answer names changes under skipped directories that were not applied.

### Toolchain and dependency bump by language (through MCP)

Every language profile is bumped through the same workspace edit, job and delivery tools.
`dependency_upgrade` keeps one support matrix:

| profile / ecosystem | outdated lookup | `apply: true` `in_range` | `apply: true` `mode: "latest"` | runner image toolchain (fixed) |
|---|---|---|---|---|
| `rust` (`Cargo.lock`) | `cargo metadata` + crates.io sparse index | `cargo update [-p <crate>]` | rewrite `Cargo.toml` constraints to newest stable + `cargo update` | Rust as pinned in this repository's `rust-toolchain.toml` (`RUSTUP_TOOLCHAIN`; ignores the target repo's `rust-toolchain.toml`) |
| `python` (`uv.lock`) | `uv tree --outdated --depth 1 --all-groups --frozen --universal` | `uv lock --upgrade[-package <pkg>]` | rewrite `pyproject.toml`/`requirements*.txt` constraints to `>=<latest>` + `uv lock --upgrade[-package <pkg>]` | uv 0.13.7; CPython **3.12, 3.13, 3.14** (`UV_PYTHON_DOWNLOADS=never`) |
| `js` / TypeScript (npm/pnpm/bun lockfile) | `npm ci` + `npm outdated --json`, `pnpm install --frozen-lockfile` + `pnpm outdated --json [--recursive]`, `bun outdated [--filter=*]` table | `npm update [-- <pkg>]`, `pnpm update [--recursive] [-- <pkg>]`, `bun update [--cwd <member>] [-- <pkg>]` | rewrite `package.json` constraints to `^<latest>` + `<pm> install` | Node **26.15.1** + npm, pnpm 9.15.3, bun 1.1.38 (**no yarn**) |
| `go` (`go.mod`) | `go list -m -u -json all` (direct modules) | `go get -u ./...` (or `go get -u -- <module>`) + `go mod tidy` | `go get -- <module>@latest` per outdated direct module + `go mod tidy` | Go **1.23.4** with `GOTOOLCHAIN=local` (no toolchain download) |
| `java` (Maven/Gradle) | `unsupported` (explicit reason) | `unsupported` | `unsupported` | JDK 21.0.5, Maven 3.9.9, Gradle 8.10.2 |
| `csharp` (.NET) | `unsupported` (explicit reason) | `unsupported` | `unsupported` | .NET SDK 8.0.404 |
| `c` (CMake/Make) | `unsupported` (no package manager/lockfile) | `unsupported` | `unsupported` | cmake/make/clang-format only |

With `packages`, the result has one more check per package, `upgrade <package>`, whose reason says
what became of it:

- `bumped: <from> -> <to>`;
- ``no_change: `<package>` stays at <version>: <why>``: the declared range or the resolver allows
  nothing newer, or it is already the newest release. The job succeeds, and its summary names these
  packages. This is reported only when a lookup confirms it;
- a failed check: the package is not a direct dependency, is a Go module under a `replace`
  directive, did not move although a newer release is allowed, or could not be confirmed.

One failed package fails the job and no files are returned; the checks of the other packages are
then `unavailable`, or `no_change`. This covers the whole job: with several sources, one failed
source means no files from any source, although the checks of the other sources keep their own
result. Without `packages`, `latest` fails when a package it rewrote did not move, and `in_range`
with nothing to change succeeds with no files.

Details and limits per language:

- **Rust** — `mode: "latest"` rewrites `Cargo.toml` version constraints (renames, workspace
  dependencies, target-specific sections and dev/build dependencies included) to the newest
  stable index release, then `cargo update` (or `cargo update -p <crate>@<version>` for a named subset).
  A constraint written in a form the edit cannot rewrite fails the job before any manifest is
  written. Path/git dependencies are skipped. The runner image compiles with its pinned toolchain
  (`RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN}`), not the workspace's `rust-toolchain.toml`.
- **Python** — `mode: "latest"` rewrites `pyproject.toml` (`[project] dependencies`,
  optional dependencies, dependency groups, Poetry tables) and `requirements*.txt` constraints
  to `>=<latest>` and refreshes `uv.lock`; options, comments, markers and direct-URL
  requirements are left intact, and transitive dependencies stay untouched. A selected
  requirement pinned with `--hash` fails the job before any manifest is rewritten, because the
  old hashes cannot match the new version and the runner does not generate new ones: select
  packages that are not hash-pinned, or regenerate that file with its own tool.
  **Toolchain pins are never changed:** `requires-python`, `.python-version`, and Dockerfile `python:3.x-slim` stay
  exactly as declared, so an estate pin such as OpenPlanner's
  `requires-python = ">=3.12,<3.13"` is respected and is never bumped past `<3.13` unless the
  caller migrates it through workspace edit ops. The image carries CPython 3.12, 3.13 and 3.14;
  a project pinning another version fails with uv's own message because downloads are off.
- **JavaScript/TypeScript** — `latest` selects only direct registry dependencies declared in
  `package.json` manifests (transitive entries reported by the manager are dropped; local
  paths, `workspace:`/`file:`/`link:` specs, git URLs and npm aliases are skipped), rewrites
  their constraints to `^<latest>`, then runs `<pm> install` to refresh the lockfile. `in_range`
  runs `<pm> update` (within ranges). npm and pnpm compare what is installed, so the lookup first
  installs the locked tree without lifecycle scripts; a lockfile out of sync with `package.json`
  fails there. Workspace members are covered. bun 1.1.38 reads `bun.lockb` only: a tree with a
  text `bun.lock` fails with a reason. Yarn is not installed (npm/pnpm/bun only), and the runner
  accepts a tree only when a resolved lockfile exists. Monorepo manifests are scanned for
  rewrites; the manager command runs at the tree root.
- **Go** — `latest` runs `go get <module>@latest` for each outdated direct module and `go mod
  tidy`; `in_range` runs `go get -u ./...` (or `go get -u <module>`) + `go mod tidy`. Major
  module upgrades still require a new module path (`/v2`), which Go resolves as a different
  module. `GOTOOLCHAIN=local` with Go 1.23.4 means a `go`/`toolchain` directive above 1.23.4
  fails with Go's own message (unsupported/failed, never a silent download).
- **Java, C#, C** — `dependency_upgrade` answers `unsupported` with an explicit reason (Maven
  `versions:*` is not allowlisted and Gradle has no dependency-update task in the image; .NET
  has no allowlisted `dotnet list package --outdated`/update command and no `dotnet-outdated`;
  C has no package manager or lockfile).
- **Toolchain pins are always workspace edits** (`write`, `edit`, `apply`, `patch`; use `grep`
  to find every reference), with the target version an explicit caller input — the service
  never guesses or downloads a toolchain. Per language, edit: Rust `rust-toolchain.toml` and
  Dockerfile `ARG RUST_TOOLCHAIN`; Python `.python-version`, `requires-python` and Dockerfile
  `FROM python:3.x`; JS `.nvmrc`, `package.json engines`/`packageManager` and Dockerfile
  `FROM node:…`; Go `go.mod` `go`/`toolchain` (or `command go mod edit -go=…`) and Dockerfile
  `FROM golang:…`; Java `pom.xml` compiler release / Gradle toolchain and Dockerfile JDK;
  C# `TargetFramework`, `global.json` and Dockerfile .NET base; C toolchain pins and Dockerfile
  base.

A Rust toolchain and dependency bump, end to end:

1. **Open the workspace** (`workspace_open` from an allowlisted git repository or an uploaded
   tree).
2. **Bump the pins with workspace edit ops** (`write`, `edit`, `apply`, `patch`; use `grep` to
   find every reference). Update `rust-toolchain.toml`'s `channel`, every Dockerfile
   `ARG RUST_TOOLCHAIN=…` default (for example root `Dockerfile`,
   `images/runner-base/Dockerfile`, `images/builder/Dockerfile`), test fixtures and README
   mentions in one atomic `apply` batch.
3. **Bump every dependency** with `run_upgrade` (`kind: dependency_upgrade`,
   `input.upgrade {apply: true, mode: "latest"}` on the Rust workspace, optionally restricted by
   `packages`). The job looks up every outdated direct crates.io dependency via `cargo metadata`
   and the crates.io sparse index, rewrites `Cargo.toml` version constraints to the latest
   stable release, runs `cargo update` (or `cargo update -p <crate>@<version>` for a named
   subset), and returns the outdated list as check findings plus the changed `Cargo.toml` and
   `Cargo.lock` files. Apply the result with `job_apply_files` (`POST /api/workspaces/apply`
   with `expected_revision`). A failed lookup or update is a `failed` check, never an empty
   success. Limits: only direct crates.io dependencies are candidates (path/git dependencies are
   skipped); constraint rewrites do not write code migrations, so incompatible API changes must
   be fixed in code and will be caught by the check/test jobs. The same flow applies to Python,
   JavaScript/TypeScript and Go trees with the rewrite/refresh rules above.
4. **Surface and fix newer-clippy lints**: run `run_check`, `run_lint` or `run_test` (the Rust
   plan is `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, doctests
   and nextest). Fix lints through the bounded `command` job (`job_submit` with
   `kind: "command"`, `input.command {argv, mutates: true}` or the generated
   `coding_action_job_command`) and apply the changed files with `job_apply_files`. The command
   allowlist accepts `cargo update` (including `--workspace`, `-p`, `--precise`),
   `cargo clippy --fix --allow-dirty --all-targets -- -D warnings`,
   `cargo fix --allow-dirty --all-targets`, `go get -u ./...` / `go get <module>@latest` and
   `npm`/`pnpm`/`bun update|outdated`; shells, URLs, `--git`, `--config`, `go install` and
   non-allowlisted flags remain refused. Command jobs for JS/Go/Java/C#/dotnet programs receive
   the same writable `/tmp` cache environment as the plan steps.
   **Toolchain limit:** job Pods compile with the runner image's pinned toolchain
   (`RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN}`, built from this repository's `rust-toolchain.toml`),
   not the workspace's `rust-toolchain.toml`; a workspace pinned newer than the deployed runner
   image does not make the Pod download it, so newer-clippy lints surface only once the runner
   base image carries that toolchain.
5. **Deliver** the workspace as a branch and PR with `deliver` (`kind: github_op`).

### Delivery and repository creation

- `deliver` submits `kind: github_op` with the workspace as `source` and an `output` spec
  (`repo`, `title`, optional `body`, `base`, `branch`, `branch_prefix`, `commit_message`,
  `draft`, `include`, `exclude`, `root`, `prune`, `mark_ready`, `allow_moved_base`,
  `expected_head`), then waits bounded to 45 s.
  `root` is a validated workspace-relative directory whose contents become the repository root;
  files outside it are not delivered and the path is refused if it escapes the workspace.
  `prune` (default `false`) deletes paths that were imported from the repository base and are
  absent from the delivered subtree — it is limited to base-recorded paths and requires a
  recorded workspace base (`workspace_base_missing` otherwise); without it delivery is
  overlay-only (add/modify, no deletions).
  A `branch` that exists keeps its commits: the delivery adds one commit on top of its head and
  applies only what the workspace changed. A repeat with nothing new leaves the branch alone
  (`branch_updated: false`). A file changed both in the workspace and on the branch is refused with
  `output_branch_conflict`, and a branch that moves during the delivery with
  `output_branch_moved`. `expected_head` pins the head SHA the branch must have; with it, a
  conflicting file takes the workspace's version.
  An upload or inline source has no base to compare with. It may change files of an existing branch
  only while the branch head is the last delivery from this service, or with `expected_head`.
  A delivery is refused with `output_branch_rewound` when the branch lost commits, or was deleted,
  after the workspace saw them there. A branch deleted after its commits reached `base` is fine.
  A protected or default branch is never delivered to (`output_branch_protected`).
  `allow_moved_base` (default `false`) delivers although the base branch moved past the workspace
  base, as long as no file changed on both sides; otherwise `workspace_base_stale`. A base commit
  that was merged into the workspace is not moved.
- `create_repo` submits `kind: repo_create` with `input.repo_create {repo, private?,
  description?}`, then waits bounded to 45 s.

## MCP tasks (SEP-2663)

With `CODING_MCP_TASKS` enabled, `coding-mcp` exposes job-backed tools through the MCP **tasks**
extension SEP-2663 (`io.modelcontextprotocol/tasks`, protocol version `2026-07-28`), so a client
gets a task handle immediately instead of holding a 45 s `tools/call` open and polling job tools.

### Negotiation

- `2026-07-28` is added to the served protocol versions (latest); `initialize` echoes a supported
  requested version, else the highest served revision strictly below `2026-07-28`.
- The extension is advertised as
  `capabilities.extensions["io.modelcontextprotocol/tasks"] = {}` only when `CODING_MCP_TASKS` is
  on **and** the client declared the extension in `initialize.params.capabilities.extensions`.
  Otherwise the `extensions` key is absent and capabilities are identical to earlier releases.
- A session is task-capable only when the flag is on, the client declared the extension, and the
  negotiated version is `2026-07-28`. Clients negotiating older versions see no change.

### Which tools return tasks

Only these tools are task-augmentable; `tools/list` marks them
`execution: {"taskSupport": "optional"}`:

- `job_submit`;
- all `run_*` helpers: `run_check`, `run_test`, `run_lint`, `run_build`, `run_format`,
  `run_lock`, `run_evaluate`, `run_scan`, `run_analyze`, `run_upgrade`, `run_report`,
  `run_parity`;
- `deliver`, `create_repo` and `job_apply_files`.

Every other tool stays synchronous and carries no `execution` key.

### `tools/call` in task mode

A call returns a task when the session is task-capable, the tool is task-augmentable, and the job
is still non-terminal after the submit/first status check — unless a task record already exists
for that job (an idempotent retry), in which case the same task handle is returned even when the
job is terminal:

- `job_submit` returns the handle immediately after the `POST /api/jobs` 202 (no status poll).
- `run_*`, `deliver` and `create_repo` submit the job and perform **one** status check; if no
  task record exists and the job is already terminal inside that sync window, the normal
  synchronous `CallToolResult` is returned.
- `job_apply_files` does not submit: it checks the existing job once; a recorded `job_apply_files`
  task returns the same task handle (terminal or not). A record owned by another tool (such as a
  `run_*` task for the same job) is never reused and no second record is written: the call follows
  the synchronous `job_apply_files` flow instead. With no record, non-terminal returns a task
  handle and terminal performs today's apply.
- Task-mode argument validation applies the same key checks and errors as the synchronous path
  before anything is submitted or a task is returned (including malformed `wait_seconds`).
- Optional `params.task: {"ttl"?: number}` is accepted and clamped to `60000..=31536000000` ms
  (default `CODING_MCP_TASK_TTL_MS`).

The result is a flattened `CreateTaskResult`:

```json
{ "resultType": "task", "taskId": "<job uuid>", "status": "working",
  "createdAt": "2026-12-17T10:00:00Z", "lastUpdatedAt": "2026-12-17T10:00:00Z",
  "ttlMs": 604800000, "pollIntervalMs": 2000 }
```

`taskId` is the coding job id; `statusMessage` is included only when non-empty. Calls without task
negotiation, calls to non-augmentable tools, and synchronous calls return the ordinary
`CallToolResult` byte-for-byte as before (no `resultType` is added). A repeated identical task
call that resolves to the same live or succeeded job returns the same `taskId` and writes no
second record; after a failed job the service creates a new job, so the retry is a new task.

### `tasks/get`

Params `{"taskId": "<uuid>"}`. The response is always `resultType: "complete"` with a flattened
task:

```json
{ "resultType": "complete", "taskId": "...", "status": "working" | "completed" | "cancelled",
  "statusMessage": "...", "createdAt": "...", "lastUpdatedAt": "...",
  "ttlMs": 604800000, "pollIntervalMs": 2000,
  "result": { "content": [], "structuredContent": {}, "isError": false } }
```

- `result` is embedded **only** when `status` is `completed`, and is the exact `CallToolResult` a
  synchronous call would have produced (success or tool error, same error class/details).
- Status mapping:

| job status | task status | result |
|---|---|---|
| `queued`, `running` | `working` | none |
| `succeeded` | `completed` | normal tool result |
| `failed`, `unsupported`, `timed_out` | `completed` | tool error result (`isError: true`) |
| `cancelled` | `cancelled` | none |

- `createdAt` is the job's `timings.queued_at`; `lastUpdatedAt` is the max of `queued_at`,
  `started_at`, `finished_at` and the adapter record's `created_at`; timestamps are ISO-8601 UTC
  `YYYY-MM-DDTHH:MM:SSZ`.
- `ttlMs` is the task's recorded TTL: `CODING_MCP_TASK_TTL_MS` unless the creating call supplied
  a (clamped) `params.task.ttl`; `pollIntervalMs` is `CODING_MCP_POLL_MS`.
- `statusMessage` carries the job error message when present, or `"cancel requested"` when the
  job view reports `cancel_requested` and the job is non-terminal; otherwise omitted.

### `tasks/cancel`

Params `{"taskId": "<uuid>"}`. Calls `POST /api/jobs/cancel {"id": taskId}` with the adapter's
tenant and token and acknowledges `{"resultType": "complete"}`. Cancellation is **cooperative**:
the task keeps reading `working` until the worker converges the job to `cancelled`. The call is
idempotent, and cancelling a terminal task still acknowledges.

### Unsupported methods and errors

`tasks/list`, `tasks/result` and `tasks/update` are not supported (coding jobs have no
`input_required` state); they return `-32601` with the method name as the message.
`server/discover` is implemented and returns a `DiscoverResult`; when the requested protocol
version is not served it returns `-32022` with `data: {"supported": [...], "requested": "..."}`.

| case | response |
|---|---|
| task flag off (`tasks/get`, `tasks/cancel`), or `tasks/list` / `tasks/result` / `tasks/update` | `-32601`, message = method name |
| tasks on, but the session did not declare the extension, or declared it while negotiating an older protocol version (no extension advertised) | `-32021` `"Missing required client capability"`, `data.requiredCapabilities.extensions["io.modelcontextprotocol/tasks"] = {}` |
| unknown, malformed, other-tenant or expired task, or missing journal task record | `-32602` `"task not found"` |
| `server/discover` with a protocol version the server does not serve | `-32022` `"Unsupported protocol version"`, `data.supported` and `data.requested` |

### TTL and journal records

- `ttlMs` is advertised from task creation, but actual expiry is keyed on terminal
  `finished_at + ttlMs`; **working tasks never expire**. After expiry, `tasks/get` and
  `tasks/cancel` answer `-32602` task not found while the underlying HTTP job remains queryable.
- Every task lookup requires the tenant-scoped journal task record
  `{task_id, tenant, tool, created_at, ttl_ms, snapshot?}`. An absent record is `-32602`
  `task not found`; the adapter never guesses a verdict from a bare job id. For composed tools
  (`run_*`, `deliver`, `job_apply_files`) the record carries the tool name and the small snapshot
  needed to rebuild the synchronous result (for `job_apply_files`, the recorded
  workspace/revision snapshot; stale-snapshot behaviour is preserved).
- Task state is a projection over the durable coding job row (`taskId` = job id); the adapter
  keeps no second task store.

### Compatibility and service-side additions

- `job_wait`, `job_status`, `job_events` and `job_cancel` are kept for clients without tasks and
  deprecated in documentation only; `job_submit`, `run_*`, `deliver` and `create_repo` are
  unchanged for synchronous callers; the HTTP jobs API is backward-compatible for API users:
  existing fields/routes unchanged; additive fields are `cancel_requested` and event `at`.
- The coding service job view gains `cancel_requested`; job events record `queued`, `started`,
  `finished`, `failed` and `cancelled` with an `at` timestamp; worker-side cancellation converges
  for `github` and the five intelligence kinds as well as Pod kinds.

## Error classes

Every adapter failure carries one stable class in `structuredContent.error.class`:

| class | meaning |
|---|---|
| `invalid_argument` | malformed tool arguments, JSON-RPC params, or a 400/422 input refusal |
| `not_found` | unknown workspace/file/job or HTTP 404 / `*_not_found` |
| `auth` | HTTP 401/403 or an allowlist refusal (`*_not_allowed`) |
| `conflict_revision` | `revision_conflict` from a stale `expected_revision` pin |
| `conflict_content` | `edit_conflict`, `patch_invalid`, idempotency conflict or other 409 |
| `path_protected` | a mutation or delivery path lies inside a read-only workspace root (`server_code: path_protected`) |
| `limit` | HTTP 413/429 or a cap code (`*_too_large`, `too_many_*`, `*limit*`) |
| `unsupported` | `unsupported_job_kind`, `sandbox_not_configured`, unknown tool/method, or unsupported result shape |
| `code_failed` | a terminal job whose checks failed, or a corrupt job result payload |
| `infra_transient` | network/5xx/timeouts, runner failure, timeout or cancellation (`retryable` where transient) |
| `stale_snapshot` | `job_apply_files` has no recorded revision or the job result names a different snapshot |

The adapter **never retries a conflict** (`conflict_revision`, `conflict_content`) and performs no
blind retries of write calls. A conflict is not `retryable`, with two exceptions: the server
code `idempotency_in_flight` means that the first, identical call is still running, and
`workspace_not_ready` means the workspace is still being created or failed. Wait
`details.retry_after_seconds` and make the same call again to get its answer. Tool-execution errors
are returned as MCP tool results with `isError: true`; JSON-RPC protocol errors use standard codes
with `error.data.class`.

## Install in Claude Code (owner-applied)

Claude Code skills and the `coding mcp-hook` / git hooks keep using the licence-bearer
`CODING_TOKEN`; Keycloak sign-in is only for the browser console and does not change this
configuration.

`~/.claude.json`, `~/.claude/settings.json` and the `~/.claude` rule files are protected; this
repository does not edit them. The owner applies the entries below. Register the MCP server
under the name **`coding`** so its tools are `mcp__coding__*`.

### Remote HTTP transport (what m4 runs)

The remote Streamable HTTP endpoint needs no local binary and no journal. In Claude Code the
server entry lives in the **top-level `mcpServers` object of `~/.claude.json`** (the user-scoped
Claude Code config) — **not** in `~/.claude/settings.json`, which does not define MCP servers:

```json
{
  "mcpServers": {
    "coding": {
      "type": "http",
      "url": "https://api.nonagentic.ai/coding/mcp",
      "headers": {
        "Authorization": "Bearer <coding-licence-token>",
        "X-Coding-Mcp-Tools": "fixed,github,workspace,execution,sessions,dev_env"
      }
    }
  }
}
```

- `type: "http"` selects the Streamable HTTP transport; `url` is the gateway path (`/coding/mcp`
  reaches the app as `/mcp`; the service serves it only when `CODING_MCP_HTTP` is enabled).
- `headers.Authorization` is the coding licence bearer — never commit or print it.
- `headers["X-Coding-Mcp-Tools"]` is the per-request tool filter (same grammar as
  `CODING_MCP_TOOLS`; a bad value is `400` `-32602`). The recommended set is
  `fixed,github,workspace,execution,sessions,dev_env` — 255 tools (~257 KB, ~64k tokens): the 52
  fixed tools plus 203 generated tools — 191 `git.*`/`github.gateway.*`/`workspace.*`/`job.*`/
  `session.*`/`dev_env.*` recipes, plus 12 other `github`-group actions (`github.pr_*` 5,
  `github.issue*` 3, `github.branch`, `github.compare`, `validation.pr`, `webhooks.list`). The
  13 group tokens are `execution`, `analysis`, `security`,
  `github`, `workspace`, `contracts`, `testing`, `quality`, `sessions`, `packages`,
  `annotations`, `projects`, `dev_env`; add one when the session needs it. Exact action tokens
  work here too: `fixed,action:git.commit,action:git.push` lists 54 tools, and
  `fixed,action:git.commit,action:git.push,action:git.merge,action:git.fetch,action:git.branch,action:git.continue,action:git.abort,action:git.status`
  lists the 60 tools the `coding-unit` flow needs (`job_submit`/`job_wait` and `github_call` are
  fixed). Without the header
  the server lists the full 377 tools (~395 KB, ~99k tokens).
- Local-filesystem tools (`source_upload`, `workspace_open` with `from.kind: "local"`) are
  stdio-only; over HTTP they fail `unsupported`. Open a workspace from `git` or an uploaded
  source instead.

### Local stdio transport

1. Register the stdio adapter (`coding-mcp`) under the name **`coding`** so its tools are
   `mcp__coding__*` — the same top-level `mcpServers` object of `~/.claude.json` for user
   scope, or a project `.mcp.json` / `--mcp-config` file as in
   [`docs/CLAUDE-CODE-CI.md`](CLAUDE-CODE-CI.md):

```json
{
  "mcpServers": {
    "coding": {
      "command": "/absolute/path/to/coding-mcp",
      "env": {
        "CODING_URL": "https://coding.example",
        "CODING_TENANT": "your-tenant",
        "CODING_TOKEN": "your-licence-token",
        "CODING_MCP_JOURNAL": "/absolute/path/to/coding-mcp.ndjson"
      }
    }
  }
}
```

2. Register the fail-closed `PreToolUse` hook in `~/.claude/settings.json` (and deny the
   built-in tools in permissions so the agent can only reach the coding server):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "/absolute/path/to/coding mcp-hook"
          }
        ]
      }
    ]
  }
}
```

`coding mcp-hook` reads the PreToolUse JSON from stdin and writes a JSON decision:
`mcp__coding__*` (with a non-empty suffix) is allowed; built-ins, other MCP servers, missing
`tool_name` and malformed input are denied. It cannot read or write any config itself.

### Fleet guard (`coding-tool-guard.py`)

`coding mcp-hook` allows only `mcp__coding__*` — the right policy for a CI or coding-dedicated
session. On the shared m4 fleet, sessions install the opt-in fleet guard
`claude-fleet/hooks/coding-tool-guard.py` instead. It is inactive by default (exits 0 without
reading stdin); it activates with `CODING_TOOL_GUARD=1` (truthy) or a
`~/.claude/state/coding-tool-guard.json` file and then allows `mcp__coding__*` plus the
non-mutating local tools a no-bash session still needs (`Read`, `Glob`, `Grep`, `LS`, `Skill`,
`TodoWrite`, `Task`, `NotebookRead`), while denying `Bash`, `Write`, `Edit`, `NotebookEdit`,
other MCP servers, malformed input and a missing `tool_name`. A single-use audited override is
`FLEET_CODING_TOOL_GUARD` (sentinel file or env reason, 15 min TTL). Ordinary sessions are
untouched while the guard is inactive.

## Verification

`tests/http_mcp.rs` covers the remote HTTP transport against a real PostgreSQL test database
(see above). `tests/mcp_adapter.rs` and `tests/mcp_tasks.rs` start a mock coding HTTP server (no
Postgres, no cluster) and drive `coding-mcp` over stdin/stdout plus `coding mcp-hook`, covering every
`@verify=L11.*` scenario in issue #85, the local `source_upload`/`workspace_open` flow and cwd
confinement escape refusals, the `deliver` `root`/`prune` contract, and MCP task negotiation,
task-augmented calls, `tasks/get`, `tasks/cancel`, concurrency, TTL/expiry and journal task
records.
