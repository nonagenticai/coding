# Claude Code sessions in CI — using `coding` instead of bash

A Claude Code session in a GitHub workflow can use the coding service's tools
(`mcp__coding__*`) with **no bash** and no repository toolchain on the runner. The session opens
a workspace, reads/searches/edits/evaluates/delivers over HTTP; the coding service runs the
compiled-in plans in its own kata Pods.

No configuration is committed to the consumer repository: the reusable workflow
`nonagenticai/ci-workflows/.github/workflows/coding-mcp.yml` builds `coding` + `coding-mcp` at
a pinned commit and writes both config files under `$RUNNER_TEMP`.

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
      # Pin the same nonagenticai/coding commit the service is deployed from.
      client_ref: <40-hex coding commit sha>
      coding_url: https://api.nonagentic.ai/coding   # GitHub-hosted runners; an in-cluster runner passes its Service URL
      tenant: nonagentic
    secrets:
      CODING_TOKEN: ${{ secrets.CODING_GATE_TOKEN }}

  session:
    needs: coding-mcp
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: run Claude with the coding MCP server and fail-closed hook
        env:
          CODING_MCP_CONFIG: ${{ needs.coding-mcp.outputs.mcp_config }}
          CODING_MCP_SETTINGS: ${{ needs.coding-mcp.outputs.settings }}
          CODING_BIN_DIR: ${{ needs.coding-mcp.outputs.bin_dir }}
        run: |
          claude -p "<task>" \
            --mcp-config "$CODING_MCP_CONFIG" \
            --settings "$CODING_MCP_SETTINGS"
```

The workflow outputs:

| output | file / value |
|---|---|
| `mcp_config` | `$RUNNER_TEMP/coding-mcp/mcp.json` — `mcpServers.coding` (`command`: the installed `coding-mcp`, env: `CODING_URL`, `CODING_TENANT`, `CODING_TOKEN`, `CODING_MCP_JOURNAL`) |
| `settings` | `$RUNNER_TEMP/coding-mcp/settings.json` — `PreToolUse` hook `coding mcp-hook` (allows only `mcp__coding__*`, denies built-ins and other MCP servers) |
| `bin_dir` | `$RUNNER_TEMP/coding-mcp-install/bin` (also holds the `coding` client) |

A missing `CODING_TOKEN` is recorded as a workflow notice; the config is written without a
bearer token and only an unauthenticated/in-cluster URL will work.

## 2. URLs and credentials

- **GitHub-hosted runners**: `https://api.nonagentic.ai/coding` with a licence token in the
  `CODING_TOKEN` secret (the same `CODING_GATE_TOKEN` secret `gate.yml` uses). The token is
  never printed; the generated files are `chmod 0600` and live under `$RUNNER_TEMP`.
- **ARC in-cluster runners**: pass the cluster-internal coding Service URL as `coding_url`
  (from the deployment manifest; it is not written into this public repository) with the tenant
  `nonagentic`; the worker's `CODING_DEFAULT_TENANT` supplies the tenant when no header is sent,
  and `CODING_TENANT` is still sent as `X-Tenant-Id`.

## 3. The loop an agent runs (no bash)

1. `workspace_open` from `{"kind":"git","repo":"owner/name","ref":"<sha>"}` (or upload a
   tarball via `POST /api/sources` then `{"kind":"upload","id":...}`), optionally
   `workspace_import` read-only Python sources under `sources/<name>`.
2. Read and analyse: `list_files`, `grep`, `read_file`, `symbols`, `workspace_graph`,
   `workspace_architecture`, `workspace_diagrams` (`conveyor_uml` JSON is importable into
   conveyor's UML 2.5.1 model vocabulary), `workspace_traceability` (BDD `@verify` scenarios and
   ArchiMate/BPMN/UML anchor ids → code anchors), `workspace_impact`.
3. Edit: `write`, `edit`, `patch`, `apply`, `move`, `delete` (all pinned by `expected_revision`;
   protected roots answer class `path_protected`).
4. Verify: `run_check`, `run_test`, `run_lint`, `run_build`, `run_format`, `run_lock`,
   `run_evaluate` (trial edits without moving the workspace), `run_scan`, `run_analyze`,
   `run_upgrade`, `run_report`; apply mutating job outputs with `job_apply_files`.
5. Deliver: `create_repo` + `deliver` (`github_op` branch + PR), PR feedback via `github_call`
   (`POST /api/github`: issues, branches, commits, PRs, Actions, workflows, repos_get/list).

A job still running past the helper's 45 s wait is polled with `job_wait` / `job_status`.

## 4. Installing the binaries outside the workflow

`scripts/install-client.sh [DEST]` installs `coding` and `coding-mcp` from a pinned commit:

```bash
CODING_CLIENT_REF=<40-hex commit> scripts/install-client.sh
```

It refuses to compile outside CI (`CI` unset) unless `CODING_ALLOW_LOCAL_BUILD=1` is set for an
interactive build on m4: local Rust compilation is retired for delivery gates (the compile
verdict is the repository's `preflight.yml`). The script installs via
`cargo install --git https://github.com/nonagenticai/coding --locked --rev "$CODING_CLIENT_REF"`,
runs `coding --version`, and smoke-checks `coding-mcp`'s `tools/list` before reporting success.

For the owner-applied registration in `~/.claude/settings.json` and the `mcp-hook` entry, see
[`docs/MCP.md`](MCP.md#install-in-claude-code-owner-applied). Those files are protected and are
not written by this repository.
