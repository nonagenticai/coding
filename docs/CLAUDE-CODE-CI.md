# Claude Code sessions in CI — using `coding` instead of bash

A Claude Code session in a GitHub workflow can use the coding service's tools
(`mcp__coding__*`) with **no bash** and no repository toolchain on the runner. The session opens
a workspace, reads/searches/edits/evaluates/delivers over HTTP; the coding service runs the
compiled-in plans in its own kata Pods.

No configuration is committed to the consumer repository: the reusable workflow
`nonagenticai/ci-workflows/.github/workflows/coding-mcp.yml` builds `coding` + `coding-mcp` at
a pinned commit, smoke-tests them, and publishes a **binaries-only** artifact. The consumer
job downloads that artifact into its own `$RUNNER_TEMP` and generates `mcp.json` +
`settings.json` there (paths from the setup job's `$RUNNER_TEMP` do not exist in another job).

## 1. Call the reusable workflow

```yaml
name: claude-with-coding

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  coding-mcp:
    uses: nonagenticai/ci-workflows/.github/workflows/coding-mcp.yml@main
    with:
      # Pin the same nonagenticai/coding commit the service is deployed from. This is a real
      # main commit (`git rev-parse origin/main` at the time of writing); update it when the
      # deployed service commit moves.
      client_ref: 19833f27ddda93dc79e35047816d22c3782910f1
      coding_url: https://api.nonagentic.ai/coding   # GitHub-hosted runners; an in-cluster runner passes its Service URL
      tenant: nonagentic
    secrets:
      CODING_TOKEN: ${{ secrets.CODING_GATE_TOKEN }}

  session:
    needs: coding-mcp
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/checkout@v7
        with:
          repository: nonagenticai/ci-workflows
          ref: main
          path: .ci-workflows
          persist-credentials: false
      - uses: actions/download-artifact@v8
        with:
          name: ${{ needs.coding-mcp.outputs.artifact_name }}
          path: ${{ runner.temp }}/coding-mcp/bin
      - name: generate coding MCP config in this job
        env:
          CODING_TOKEN: ${{ secrets.CODING_GATE_TOKEN }}
          CODING_URL: https://api.nonagentic.ai/coding
          CODING_TENANT: nonagentic
        run: bash .ci-workflows/${{ needs.coding-mcp.outputs.configure_script }}
      - name: install Claude Code CLI
        run: |
          curl -fsSL https://claude.ai/install.sh | bash
          echo "${HOME}/.local/bin" >> "$GITHUB_PATH"
      - name: run Claude with the coding MCP server and fail-closed hook
        env:
          # Claude Code agent auth (separate from the coding service token) through the estate
          # inference-router. No Anthropic API key: ANTHROPIC_AUTH_TOKEN is a 43-char licence
          # bearer on an `inference-router` licence.
          ANTHROPIC_BASE_URL: https://api.nonagentic.ai/inference-router
          ANTHROPIC_AUTH_TOKEN: ${{ secrets.INFERENCE_ROUTER_TOKEN }}
          ANTHROPIC_MODEL: local-llm
          ANTHROPIC_DEFAULT_OPUS_MODEL: local-llm
          ANTHROPIC_DEFAULT_SONNET_MODEL: local-llm
          ANTHROPIC_DEFAULT_HAIKU_MODEL: local-llm
          CLAUDE_CODE_SUBAGENT_MODEL: local-llm
          CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: "1"
        run: |
          unset ANTHROPIC_API_KEY || true
          claude -p "<task>" \
            --mcp-config "$RUNNER_TEMP/coding-mcp/mcp.json" \
            --settings "$RUNNER_TEMP/coding-mcp/settings.json"
```

The concrete consumer workflow using this configuration is
`nonagenticai/conveyor:.github/workflows/coding-claude-ci.yml`.

The step above installs the Claude Code CLI with the official installer
(`curl -fsSL https://claude.ai/install.sh | bash`, which places it under `~/.local/bin`;
`npm install -g @anthropic-ai/claude-code` is the npm alternative). Local installs use the same
routes (`curl -fsSL https://claude.ai/install.sh | bash`, or `brew install --cask claude-code`
on macOS).

The workflow outputs:

| output | value |
|---|---|
| `artifact_name` | the binaries-only artifact (`coding`, `coding-mcp`) for the consumer job to download |
| `configure_script` | repo-relative path of the generator script in `ci-workflows` (`scripts/coding-mcp-configure.sh`) |

Running the configure script in the consumer job writes:

| file / value | content |
|---|---|
| `$RUNNER_TEMP/coding-mcp/mcp.json` | `mcpServers.coding` (`command`: the installed `coding-mcp`, env: `CODING_URL`, `CODING_TENANT`, `CODING_TOKEN`, `CODING_MCP_JOURNAL`), mode `0600` |
| `$RUNNER_TEMP/coding-mcp/settings.json` | `PreToolUse` hook `coding mcp-hook` (allows only `mcp__coding__*`, denies built-ins and other MCP servers), mode `0600` |

`CODING_TOKEN` is read from the consumer job's own environment and is never put in the
artifact. A missing `CODING_TOKEN` is recorded as a workflow notice; the config is written
without a bearer token and only an unauthenticated/in-cluster URL will work.

## 2. URLs and credentials

### Coding service token (`CODING_GATE_TOKEN`, per consumer repository)

Each consumer repository sets its own Actions secret named `CODING_GATE_TOKEN` (the same
secret name `gate.yml` uses) holding a coding licence bearer token for the repository's tenant:

```bash
gh secret set CODING_GATE_TOKEN -R <owner>/<consumer-repo> --body "<licence-token>"
```

Secrets are not inherited across reusable workflows: the calling job must map
`CODING_TOKEN: ${{ secrets.CODING_GATE_TOKEN }}` explicitly, as in the snippet above. The token
is never printed; the generated files are `chmod 0600` and live under `$RUNNER_TEMP`.

- **GitHub-hosted runners**: `https://api.nonagentic.ai/coding` with `CODING_GATE_TOKEN`.
- **ARC in-cluster runners**: pass the cluster-internal coding Service URL as `coding_url`
  (from the deployment manifest; it is not written into this public repository) with the tenant
  `nonagentic`; the worker's `CODING_DEFAULT_TENANT` supplies the tenant when no header is sent,
  and `CODING_TENANT` is still sent as `X-Tenant-Id`.

### Claude Code CLI auth (`INFERENCE_ROUTER_TOKEN` via the inference-router)

Claude Code authenticates separately from the coding service. The working CI route is the estate
inference-router: Claude Code CLI speaks the Anthropic Messages dialect to it, with
`ANTHROPIC_BASE_URL=https://api.nonagentic.ai/inference-router`. The router serves
`/v1/messages` and `/v1/messages/count_tokens` and meters calls the same way as
`/v1/chat/completions`.

- **`ANTHROPIC_BASE_URL`**: `https://api.nonagentic.ai/inference-router`
- **`ANTHROPIC_AUTH_TOKEN`**: a 43-char licence bearer on an `inference-router` licence, stored
  as the repo secret `INFERENCE_ROUTER_TOKEN` and exposed to the `claude` step only.
- **Models**: set `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`,
  `ANTHROPIC_DEFAULT_SONNET_MODEL`, `ANTHROPIC_DEFAULT_HAIKU_MODEL` and
  `CLAUDE_CODE_SUBAGENT_MODEL` all to `local-llm`.
- **`CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`**: `1`.
- **`ANTHROPIC_API_KEY`**: unset (`unset ANTHROPIC_API_KEY || true` in the step), so the CLI
  cannot fall back to a real Anthropic key.

**Alternative only — direct Anthropic auth.** If a consumer cannot use the router, it can instead
use one of:

- **API key**: create a key in the Claude Console and set `ANTHROPIC_API_KEY` on the `claude`
  step (repo secret `ANTHROPIC_API_KEY`). In `-p` mode the key is always used when present.
- **Subscription OAuth token**: run `claude setup-token` locally (requires a Pro, Max, Ultra,
  Team or Enterprise plan), store the printed token as the `CLAUDE_CODE_OAUTH_TOKEN` repo
  secret, and expose it to the `claude` step. This is the CI path where browser `/login` is not
  available.

If both are present, `ANTHROPIC_API_KEY` takes precedence over `CLAUDE_CODE_OAUTH_TOKEN`.
Interactive `/login` uses a browser OAuth flow and is for local use, not CI. Keep these
secrets on the `claude` step only; `coding-mcp` only reads `CODING_TOKEN`.

## 3. The loop an agent runs (no bash)

1. `workspace_open` from `{"kind":"git","repo":"owner/name","ref":"<sha>"}`,
   `{"kind":"local","dir":"."}` (packs the checked-out working tree under the MCP server cwd
   and uploads it via `POST /api/sources`; paths escaping the cwd are refused), or upload a
   tarball with `source_upload` / `POST /api/sources` then `{"kind":"upload","id":...}`;
   optionally `workspace_import` read-only Python sources under `sources/<name>`.
2. Read and analyse: `list_files`, `grep`, `read_file`, `symbols`, `workspace_graph`,
   `workspace_architecture`, `workspace_diagrams` (`conveyor_uml` JSON is importable into
   conveyor's UML 2.5.1 model vocabulary), `workspace_traceability` (BDD `@verify` scenarios and
   ArchiMate/BPMN/UML anchor ids → code anchors), `workspace_impact`.
3. Edit: `write`, `edit`, `patch`, `apply`, `move`, `delete` (all pinned by `expected_revision`;
   protected roots answer class `path_protected`).
4. Verify: `run_check`, `run_test`, `run_lint`, `run_build`, `run_format`, `run_lock`,
   `run_evaluate` (trial edits without moving the workspace), `run_scan`, `run_analyze`,
   `run_upgrade`, `run_report`; apply mutating job outputs with `job_apply_files`.
5. Deliver: `create_repo` + `deliver` (`github_op` branch + PR; optional `root` confines the
   delivered subtree and `prune` deletes only base-imported paths absent from it), PR feedback
   via `github_call` (`POST /api/github`: issues, branches, commits, PRs, Actions, workflows,
   repos_get/list).

A job still running past the helper's 45 s wait is polled with `job_wait` / `job_status`.

The `coding-mcp` binary supports MCP tasks (SEP-2663, protocol `2026-07-28`) when
`CODING_MCP_TASKS=1` is set in its environment: job-backed tools return a task handle and a
modern client that declares `io.modelcontextprotocol/tasks` can rely on `tasks/get` instead of
polling `job_wait`/`job_status`. No workflow change is required here.

## 4. Interactive Claude Code sessions (sessions, dev_env, tool filter)

A Claude Code session on a developer machine (m4) reaches the same coding service over the
remote HTTP MCP endpoint instead of the CI stdio adapter. The owner-applied entry is in
[`docs/MCP.md`](MCP.md#install-in-claude-code-owner-applied):

- `type: "http"`, `url: https://api.nonagentic.ai/coding/mcp`, headers
  `Authorization: Bearer <coding-licence-token>` and
  `X-Coding-Mcp-Tools: fixed,github,workspace,execution,sessions,dev_env` — in the top-level
  `mcpServers` object of `~/.claude.json` (not `~/.claude/settings.json`).

### Tool filter

`X-Coding-Mcp-Tools` is the per-request override of `CODING_MCP_TOOLS` (same grammar: `all`,
`fixed`, or comma-separated `fixed` and/or action-group tokens; a bad value is `400` `-32602`).
The 13 groups are `execution`, `analysis`, `security`, `github`, `workspace`, `contracts`,
`testing`, `quality`, `sessions`, `packages`, `annotations`, `projects`, `dev_env`. The
recommended set `fixed,github,workspace,execution,sessions,dev_env` lists 250 tools (~257 KB,
~64k tokens): the 52 fixed tools plus 198 generated tools — 186 `git.*`/`github.gateway.*`/
`workspace.*`/`job.*`/`session.*`/`dev_env.*` recipes, plus 12 other `github`-group actions
(`github.pr_*` 5, `github.issue*` 3, `github.branch`, `github.compare`, `validation.pr`,
`webhooks.list`). Without the header the server lists the full 376 tools
(52 fixed + 324 generated, ~395 KB, ~99k tokens); `fixed` alone is 52. A filtered-out tool is
neither listed nor callable (`unsupported`); the `coding_action_session_*` /
`coding_action_dev_env_*` tools need the `sessions` / `dev_env` groups.

### `sessions` (`session.*`) — ephemeral sandbox Pod

The `sessions` group is the opt-in, TTL-bounded sandbox for running a bounded command or
service inside a kata Pod holding one pinned workspace revision. Ten catalog actions
(`session.open`, `session.status`, `session.exec`, `session.service_start`,
`session.services_list`, `session.service_stop`, `session.service_probe`, `session.sync`,
`session.close`, `session.reap`; generated tools `coding_action_session_*`):

- `session.open` takes `workspace_id`, optional `revision`, optional `ttl_seconds` (default 900,
  clamped to 3600) and requires `opt_in: true`. It is **asynchronous**: `201` at once with the
  row in `opening` state; poll `session.status` until `open` or `failed` (a detached task waits
  up to 480 s for the Pod, covering a cold runner-image pull; a silent 5 s heartbeat for 120 s
  reaps the open as `opening_timeout`). Never call `exec`/services/`sync` before `open` — an
  `opening` session answers `409 session_opening`.
- `session.exec` runs an allowlisted `argv` (never a shell string) with optional relative `cwd`
  and `timeout_seconds` (default 60, at most 300). Services: `ready_timeout_seconds` default 30
  max 120, `max_lifetime_seconds` default 3600 max 14400. `session.close` deletes the Pod and
  reports `verified_absent` (polls up to 25 s).

### `dev_env` (`dev_env.*`) — persistent workspace dev container

The 19 `dev_env.*` actions (`coding_action_dev_env_*`) manage the repository's own dev
environment (kata Pod, 24 h idle / 7 days maximum) with a real git checkout and login shell:
`dev_env.resolve`, `dev_env.open`, `dev_env.status`, `dev_env.close`, `dev_env.reopen`,
`dev_env.sync`, `dev_env.reap`, `dev_env.exec`, `dev_env.exec_cancel`, `dev_env.command_start`,
`dev_env.command_list`, `dev_env.command_log`, `dev_env.command_stop`, `dev_env.service_start`,
`dev_env.service_list`, `dev_env.service_log`, `dev_env.service_stop`, `dev_env.service_probe`,
`dev_env.gates`.

- `dev_env.resolve` resolves a `coding.dev_env_spec/1` from `.coding/dev-env.json`, a caller
  definition or ecosystem detection (e.g. Rust via `Cargo.toml` + `Cargo.lock`).
- `dev_env.open` is asynchronous: a running container is reused (`state: "running"`,
  `reused: true`); otherwise it answers `state: "starting"` and a detached task waits up to
  480 s (cold runner-image pull measured ~3.5 min on mf1). Poll `dev_env.status` until
  `running` or `failed`; `exec`/`sync`/commands/services refuse a non-running container with
  `409 dev_container_not_running`.
- `dev_env.exec` runs `/bin/bash -lc <command>` or `argv` with `cwd`, bounded non-secret `env`,
  `timeout_seconds` (default 120, max 86400) and optional throwaway postgres/redis DSNs. Output
  is capped (32 KiB stdout / 16 KiB stderr) and reports `exit_code`, `signal`, `duration_ms`,
  `timed_out`, `cancelled`. `dev_env.command_start` / `command_log` / `command_stop` run
  background commands; `dev_env.service_*` manage loopback services; `dev_env.gates` runs the
  repository's `gates.fast[]` recipes (advisory feedback, never the CI verdict).
- `dev_env.sync` returns the checkout's changed/added/deleted files and with `apply: true` and
  `expected_revision` writes them as one workspace revision (409 on a moved workspace).

### Timeouts

| hop | budget |
|---|---|
| `/coding/mcp` route (istio VirtualService) | 360 s — a direct/tailnet caller (m4 resolves `api.nonagentic.ai` to the tailnet) gets the full budget; Cloudflare caps a non-streaming response at ~100 s to first byte |
| `/coding/api/sessions/` REST route | 360 s (the generic `/coding/` route keeps Envoy's 15 s default) |
| MCP loopback client (`src/mcp/client.rs`, stdio and in-service HTTP) | 330 s per request — above the 300 s `session.exec` cap, below the 360 s route |
| `session.exec` | default 60 s, max 300 s; `session.open` async, up to 480 s background, 120 s heartbeat |
| `dev_env.exec` | default 120 s, max 86400 s in the spec, but effectively ≤ 330 s over MCP (the loopback client); long work → `dev_env.command_start` + `dev_env.command_log` |
| service readiness | `ready_timeout_seconds` default 30 s, max 120 s |

Claude Code may background a tool call that runs past ~120 s instead of failing it; poll
`session.status` / `dev_env.status` rather than expecting the open call to block. A job still
running past the 45 s wait of `run_*`/`job_wait` returns `wait_timed_out: true` — keep polling
`job_wait`/`job_status` until terminal.

### Pinned revision

A session and a dev container each pin the workspace revision they were opened at. Workspace
edits made after `open` are **not** in the Pod: `reopen` (or `close` + `open`) reconstructs from
the current workspace tree (in-memory state is lost and reported), and `sync` goes container →
workspace only (with `apply: true`). To run edited code, reopen the dev container (`dev_env.reopen`)
or close and open a new session at the new revision — sessions have no `reopen` action — or run
the gate job (`run_check`/`run_test`) on the workspace.

## 5. Claude Code session workflow (MCP.md + this file)

The end-to-end loop a Claude Code session runs against the coding service (remote HTTP MCP,
recommended header `fixed,github,workspace,execution,sessions,dev_env`; registration in
[`docs/MCP.md`](MCP.md#install-in-claude-code-owner-applied)):

1. **Workspace** — `workspace_open` from `{"kind":"git","repo":"owner/name","ref":"<base>"}`
   (or `coding_action_workspace_create`); record the workspace id and revision. Over HTTP use a
   git or uploaded source (`local`/`source_upload` are stdio-only).
2. **Read and edit** — `workspace_status`, `list_files`, `grep`, `read_file`, `symbols`; edit
   with `apply`/`write`/`edit`/`patch`/`move`/`delete`, pinned by `expected_revision` (a
   `409 revision_conflict` means re-read and reapply).
3. **Gate** — `run_check` (or `run_test`/`run_lint`/`run_build`) on the workspace revision;
   poll `job_wait`/`job_status` until terminal and read `result.status`/`checks[]`. The gate
   verdict comes from the service's own runner Pods, not from a local shell.
4. **Toolchain / shell** — `dev_env.resolve` → `dev_env.open` → poll `dev_env.status` until
   `running` → `dev_env.exec` (bash) / `dev_env.command_*` / `dev_env.service_*`; or the
   ephemeral `session.open` → `session.status` → `session.exec` → `session.close`. `dev_env.sync` /
   `dev_env.reopen` move edits between the container and the workspace (pinned revision).
5. **Deliver** — `deliver` (or `job_submit` kind `github_op`) creates the branch and PR from the
   workspace; pass `branch` (the `github_op` job input uses `output.branch`) to keep one branch
   + PR per unit. A later delivery adds a commit to it; commits already there are kept.
6. **CI** — read the PR and checks via `github_call` (`pulls_get`, `pulls_checks`,
   `pulls_commits_list`) or a `ci_wait` job (`job_submit` kind `ci_wait`, then `job_wait`);
   comment/review via `pulls_comment`/`pulls_review`.

## 6. Installing the binaries outside the workflow

`scripts/install-client.sh [DEST]` installs `coding` and `coding-mcp` from a pinned commit:

```bash
CODING_CLIENT_REF=19833f27ddda93dc79e35047816d22c3782910f1 scripts/install-client.sh
```

`CODING_CLIENT_REF` is a real `nonagenticai/coding` main commit (pin the commit the service is
deployed from, as with `client_ref` above).

It refuses to compile outside CI (`CI` unset) unless `CODING_ALLOW_LOCAL_BUILD=1` is set for an
interactive build on m4: local Rust compilation is retired for delivery gates (the compile
verdict is the repository's `preflight.yml`). The script installs via
`cargo install --git https://github.com/nonagenticai/coding --locked --rev "$CODING_CLIENT_REF"`,
runs `coding --version`, and smoke-checks `coding-mcp`'s `tools/list` before reporting success.

For the owner-applied registration (the HTTP and stdio `mcpServers` entries in `~/.claude.json`,
the `PreToolUse` `mcp-hook` entry in `~/.claude/settings.json`, and the fleet guard
`coding-tool-guard.py`), see
[`docs/MCP.md`](MCP.md#install-in-claude-code-owner-applied). Those files are protected and are
not written by this repository.

## 7. What is proven here

- **Covered by this repository's tests**: the `coding-mcp` tool surface, local
  `source_upload`/`workspace_open` packing and cwd confinement refusals, error classes and
  `deliver` `root`/`prune` forwarding against a mock HTTP server (`tests/mcp_adapter.rs`);
  server-side delivery `root`/`prune` behaviour (`tests/deliver.rs`); the client pack/upload
  path used by the CLI. `preflight.yml` runs `cargo fmt --check` and clippy on this tree.
- **Router path (probed)**: `POST https://api.nonagentic.ai/inference-router/v1/messages` with
  model `local-llm` returned HTTP 200. The router serves `/v1/messages` and
  `/v1/messages/count_tokens` and meters calls like `/v1/chat/completions`.
- **Not proven in this repository**: the reusable workflow
  `nonagenticai/ci-workflows/.github/workflows/coding-mcp.yml` and a full consumer Claude Code
  CLI workflow run live in the consumer repository; the full consumer workflow run is proven in
  `nonagenticai/conveyor:.github/workflows/coding-claude-ci.yml`, not here. An end-to-end call
  against a deployed coding service with real `CODING_GATE_TOKEN` secrets is likewise confirmed
  by a run there.
