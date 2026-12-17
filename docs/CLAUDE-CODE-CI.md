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
      client_ref: 45db1807a53ed0d2c7ba3f38c232b51566e23e17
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

## 4. Installing the binaries outside the workflow

`scripts/install-client.sh [DEST]` installs `coding` and `coding-mcp` from a pinned commit:

```bash
CODING_CLIENT_REF=45db1807a53ed0d2c7ba3f38c232b51566e23e17 scripts/install-client.sh
```

`CODING_CLIENT_REF` is a real `nonagenticai/coding` main commit (pin the commit the service is
deployed from, as with `client_ref` above).

It refuses to compile outside CI (`CI` unset) unless `CODING_ALLOW_LOCAL_BUILD=1` is set for an
interactive build on m4: local Rust compilation is retired for delivery gates (the compile
verdict is the repository's `preflight.yml`). The script installs via
`cargo install --git https://github.com/nonagenticai/coding --locked --rev "$CODING_CLIENT_REF"`,
runs `coding --version`, and smoke-checks `coding-mcp`'s `tools/list` before reporting success.

For the owner-applied registration in `~/.claude/settings.json` and the `mcp-hook` entry, see
[`docs/MCP.md`](MCP.md#install-in-claude-code-owner-applied). Those files are protected and are
not written by this repository.

## 5. What is proven here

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
