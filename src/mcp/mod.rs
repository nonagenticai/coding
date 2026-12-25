//! Local stdio MCP adapter (`coding-mcp`) and the fail-closed `coding mcp-hook` helper.
//!
//! The adapter is an HTTP client only: it talks to the coding service's existing static-POST
//! routes, keeps a small append-only journal (aliases, revisions, job ids, idempotency keys) and
//! never stores repository content or the tenant token.

mod actions;
pub(crate) mod client;
mod error;
pub mod filter;
pub mod hook;
pub mod http;
mod journal;
mod protocol;
mod tasks;
mod tools;

/// Run the stdio MCP server until stdin closes.
pub use protocol::run_stdio;

/// The generated `coding_action_*` MCP tool definitions for the catalog actions `filter`
/// exposes, with the same typed field schemas the HTTP `tools/list` advertises.
#[must_use]
pub fn catalog_tool_definitions(filter: &filter::ToolFilter) -> Vec<serde_json::Value> {
    actions::definitions(filter)
}
