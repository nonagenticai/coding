//! MCP tool-surface filter (`CODING_MCP_TOOLS`, HTTP header `X-Coding-Mcp-Tools`).
//!
//! The full surface is the 52 fixed tools plus one generated `coding_action_*` tool per catalog
//! action — 303 definitions, ~324 KB of JSON (about 80k tokens) a client loads into its context
//! before it can call anything. A filter narrows what `tools/list` advertises and what
//! `tools/call` accepts:
//!
//! * unset, empty or `all` — the full surface (the default, unchanged);
//! * `fixed` — only the fixed tools from `tools::definitions()`;
//! * a comma-separated list of `fixed` and/or action-group names (`execution`, `analysis`,
//!   `security`, `github`, `workspace`, `contracts`, `testing`, `quality`, `sessions`,
//!   `packages`, `annotations`, `projects`, `dev_env`) — the fixed tools when `fixed` is named,
//!   plus the generated tools of the named groups.
//!
//! An unknown token is an error, never silently ignored: `coding serve` refuses to start on a
//! bad `CODING_MCP_TOOLS`, the stdio adapter refuses the connection, and an HTTP request with a
//! bad `X-Coding-Mcp-Tools` header is answered `-32602`.

use std::collections::BTreeSet;

use super::actions::TOOL_PREFIX;
use crate::action_catalog::{self, ActionGroup};

/// Environment variable selecting the tools this MCP server exposes.
pub const TOOLS_ENV: &str = "CODING_MCP_TOOLS";
/// HTTP request header overriding [`TOOLS_ENV`] for one request (lowercase, as Envoy normalises).
pub const TOOLS_HEADER: &str = "x-coding-mcp-tools";

/// Which MCP tools `tools/list` advertises and `tools/call` accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFilter {
    /// Whether the fixed tools from `tools::definitions()` are exposed.
    fixed: bool,
    /// Action groups whose generated `coding_action_*` tools are exposed; `None` = every group.
    groups: Option<BTreeSet<String>>,
}

impl ToolFilter {
    /// The full surface: every fixed tool and every generated action tool.
    #[must_use]
    pub fn all() -> Self {
        Self {
            fixed: true,
            groups: None,
        }
    }

    /// Parse a filter expression: `all`, `fixed`, or comma-separated `fixed`/group tokens.
    ///
    /// # Errors
    ///
    /// The message names the unknown token, the empty selection or the misplaced `all`.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::all());
        };
        if value.eq_ignore_ascii_case("all") {
            return Ok(Self::all());
        }
        let mut fixed = false;
        let mut groups = BTreeSet::new();
        for token in value
            .split(',')
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
        {
            if token == "all" {
                return Err("\"all\" cannot be combined with other tokens".to_owned());
            } else if token == "fixed" {
                fixed = true;
            } else if let Some(group) = group_from_token(&token) {
                groups.insert(group.as_str().to_owned());
            } else {
                return Err(format!(
                    "unknown token {token:?}; expected \"all\", \"fixed\" or one of: {}",
                    group_tokens().join(", ")
                ));
            }
        }
        if !fixed && groups.is_empty() {
            return Err("selects no tools".to_owned());
        }
        Ok(Self {
            fixed,
            groups: Some(groups),
        })
    }

    /// Whether the fixed tools (`tools::definitions()`) are exposed.
    #[must_use]
    pub fn includes_fixed(&self) -> bool {
        self.fixed
    }

    /// Whether the generated tools of `group` are exposed.
    #[must_use]
    pub fn includes_group(&self, group: ActionGroup) -> bool {
        self.groups
            .as_ref()
            .is_none_or(|groups| groups.contains(group.as_str()))
    }

    /// Whether a tool name is exposed by this filter.
    ///
    /// An unknown name is allowed through when the filter is the full surface, so the
    /// dispatcher still answers its own `unknown tool` error; a narrowed filter refuses it.
    #[must_use]
    pub fn allows(&self, name: &str) -> bool {
        if name.starts_with(TOOL_PREFIX) {
            action_catalog::catalog()
                .actions
                .iter()
                .find(|entry| super::actions::tool_name(&entry.id) == name)
                .map_or(self.groups.is_none(), |entry| {
                    self.includes_group(entry.group)
                })
        } else {
            self.fixed
        }
    }
}

fn group_tokens() -> Vec<&'static str> {
    ActionGroup::ALL
        .iter()
        .copied()
        .map(ActionGroup::as_str)
        .collect()
}

fn group_from_token(token: &str) -> Option<ActionGroup> {
    ActionGroup::ALL
        .iter()
        .copied()
        .find(|group| group.as_str() == token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_all_parse_to_the_full_surface() {
        for raw in [None, Some(""), Some("  "), Some("all"), Some("ALL")] {
            let filter = ToolFilter::parse(raw).unwrap_or_else(|error| panic!("{raw:?}: {error}"));
            assert_eq!(filter, ToolFilter::all(), "{raw:?}");
            assert!(filter.includes_fixed());
            assert!(filter.allows("workspace_open"));
            assert!(filter.allows("coding_action_workspace_create"));
            // Unknown names fall through to the dispatcher's own error on the full surface.
            assert!(filter.allows("no_such_tool"));
            assert!(filter.allows("coding_action_no_such_action"));
        }
    }

    #[test]
    fn fixed_keeps_the_fixed_tools_and_drops_generated_ones() {
        let filter = ToolFilter::parse(Some("fixed")).unwrap();
        assert!(filter.includes_fixed());
        assert!(filter.allows("workspace_open"));
        assert!(!filter.allows("coding_action_workspace_create"));
        assert!(filter.allows("run_check"));
        assert!(!filter.includes_group(ActionGroup::Workspace));
    }

    #[test]
    fn group_tokens_expose_only_those_generated_tools() {
        let filter = ToolFilter::parse(Some("fixed, workspace")).unwrap();
        assert!(filter.includes_fixed());
        assert!(filter.includes_group(ActionGroup::Workspace));
        assert!(filter.allows("workspace_open"));
        assert!(filter.allows("coding_action_workspace_create"));
        assert!(!filter.allows("coding_action_job_test"));
        assert!(filter.allows("run_check"));

        let only = ToolFilter::parse(Some("testing")).unwrap();
        assert!(!only.includes_fixed());
        assert!(!only.allows("workspace_open"));
        assert!(only.allows("coding_action_testing_run"));
        assert!(!only.allows("coding_action_workspace_create"));
        assert!(!only.allows("no_such_tool"));
    }

    #[test]
    fn unknown_tokens_and_empty_selections_are_errors() {
        let error = ToolFilter::parse(Some("bogus")).unwrap_err();
        assert!(error.contains("unknown token \"bogus\""), "{error}");
        assert!(ToolFilter::parse(Some("all,workspace")).is_err());
        assert!(ToolFilter::parse(Some(",")).is_err());
    }

    #[test]
    fn every_action_group_is_a_token_and_the_catalog_uses_only_them() {
        for group in ActionGroup::ALL {
            let filter = ToolFilter::parse(Some(group.as_str())).unwrap();
            assert!(filter.includes_group(group), "{}", group.as_str());
            assert!(
                !filter.includes_fixed(),
                "{} must not select the fixed tools",
                group.as_str()
            );
        }
        for entry in action_catalog::catalog().actions {
            assert!(
                ActionGroup::ALL.contains(&entry.group),
                "action {} has a group outside ActionGroup::ALL",
                entry.id
            );
        }
    }
}
