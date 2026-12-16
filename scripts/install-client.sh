#!/usr/bin/env bash
# Install `coding` and `coding-mcp` from a PINNED nonagenticai/coding commit.
#
#   CODING_CLIENT_REF=<40-hex commit> scripts/install-client.sh [DEST]
#
# DEST is a directory; default ~/.local/bin. The script installs with
# `cargo install --git https://github.com/nonagenticai/coding --locked --rev "$CODING_CLIENT_REF"`
# and proves the install by running what it produced (coding --version and a coding-mcp
# tools/list smoke over stdin) — a build script that reports success without running its output
# is a gate that cannot fail.
#
# Local Rust compilation is retired on this estate: the script refuses outside CI (CI unset)
# unless CODING_ALLOW_LOCAL_BUILD=1 is set for an interactive build on m4. CI uses the reusable
# workflow nonagenticai/ci-workflows/.github/workflows/coding-mcp.yml; see docs/CLAUDE-CODE-CI.md.
set -euo pipefail

DEST="${1:-$HOME/.local/bin}"
REF="${CODING_CLIENT_REF:-}"

case "$REF" in
  ''|*[!0-9a-f]*)
    echo "ERROR: CODING_CLIENT_REF must be a full 40-hex nonagenticai/coding commit sha." >&2
    exit 2
    ;;
esac
if [ "${#REF}" -ne 40 ]; then
  echo "ERROR: CODING_CLIENT_REF must be a full 40-hex commit sha, got ${#REF} chars." >&2
  exit 2
fi

if [ -z "${CI:-}" ] && [ "${CODING_ALLOW_LOCAL_BUILD:-}" != "1" ]; then
  echo "ERROR: refusing to compile Rust outside CI. Local Rust compilation is retired;" >&2
  echo "       run this in a GitHub-hosted workflow, or set CODING_ALLOW_LOCAL_BUILD=1 for" >&2
  echo "       an interactive build on m4 (docs/CLAUDE-CODE-CI.md)." >&2
  exit 2
fi

ROOT="$(mktemp -d "${RUNNER_TEMP:-/tmp}/coding-install.XXXXXX")"
trap 'rm -rf "$ROOT"' EXIT

echo "==> installing coding + coding-mcp at $REF"
cargo install --git https://github.com/nonagenticai/coding --locked --rev "$REF" \
  --bin coding --bin coding-mcp --root "$ROOT"

mkdir -p "$DEST"
install -m 0755 "$ROOT/bin/coding" "$DEST/coding"
install -m 0755 "$ROOT/bin/coding-mcp" "$DEST/coding-mcp"

version="$("$DEST/coding" --version)"
echo "==> coding: $version"

# Smoke the stdio adapter without touching the network: initialize + tools/list on stdin.
out="$ROOT/mcp-out.ndjson"
in="$ROOT/mcp-in.ndjson"
cat >"$in" <<'JSONL'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"install-smoke","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
JSONL
env CODING_URL="${CODING_URL:-http://127.0.0.1:1}" CODING_TENANT="${CODING_TENANT:-local}" \
  CODING_MCP_JOURNAL="$ROOT/journal.ndjson" \
  "$DEST/coding-mcp" <"$in" >"$out"
grep -q '"tools"' "$out" || {
  echo "ERROR: coding-mcp tools/list answered without a tools array." >&2
  exit 1
}
echo "==> coding-mcp: tools/list ok"
echo "installed coding $version and coding-mcp at $DEST"
