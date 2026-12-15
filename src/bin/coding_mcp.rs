#![forbid(unsafe_code)]
//! `coding-mcp`: a local stdio MCP server that adapts the coding HTTP API for Claude Code and
//! other stdio MCP frameworks. It stores no repository content and no tokens; see `docs/MCP.md`.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    coding::mcp::run_stdio().await
}
