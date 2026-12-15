//! Fail-closed Claude Code `PreToolUse` hook: allow only `mcp__coding__*` tools.
//!
//! The hook reads the hook JSON from stdin and writes one `hookSpecificOutput` JSON object. A
//! malformed payload, a missing `tool_name`, a built-in tool or an MCP tool from any other server
//! is denied. The adapter does not edit the owner's protected `~/.claude` settings; installation
//! is documented in `docs/MCP.md` for the owner to apply.

use std::io::{Read, Write};
use std::process::ExitCode;

use serde_json::{Value, json};

const CODING_TOOL_PREFIX: &str = "mcp__coding__";

/// Entrypoint for `coding mcp-hook`: read stdin, write the decision, exit 0.
pub fn run() -> ExitCode {
    let mut input = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut input) {
        let decision = deny(format!("hook input could not be read: {error}"));
        return write_decision(&decision);
    }
    write_decision(&decision_for(&input))
}

fn write_decision(decision: &Value) -> ExitCode {
    let line = match serde_json::to_string(decision) {
        Ok(line) => line,
        Err(error) => {
            eprintln!("coding mcp-hook: cannot serialise decision: {error}");
            return ExitCode::from(2);
        }
    };
    let mut stdout = std::io::stdout();
    if writeln!(stdout, "{line}").is_err() || stdout.flush().is_err() {
        eprintln!("coding mcp-hook: cannot write decision to stdout");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn decision_for(input: &str) -> Value {
    let Ok(payload) = serde_json::from_str::<Value>(input) else {
        return deny("malformed hook input");
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return deny("hook input has no tool_name");
    };
    if let Some(suffix) = tool_name.strip_prefix(CODING_TOOL_PREFIX)
        && !suffix.is_empty()
    {
        return allow(tool_name);
    }
    deny(format!(
        "tool {tool_name:?} is denied; only {CODING_TOOL_PREFIX}* tools are allowed"
    ))
}

fn allow(tool_name: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": format!("allowed coding MCP tool {tool_name}")
        }
    })
}

fn deny(reason: impl Into<String>) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(input: &str) -> &'static str {
        let value = decision_for(input);
        if value
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(Value::as_str)
            == Some("allow")
        {
            "allow"
        } else {
            "deny"
        }
    }

    #[test]
    fn only_coding_mcp_tools_are_allowed() {
        assert_eq!(decision(r#"{"tool_name":"mcp__coding__write"}"#), "allow");
        assert_eq!(decision(r#"{"tool_name":"Bash"}"#), "deny");
        assert_eq!(decision(r#"{"tool_name":"Read"}"#), "deny");
        assert_eq!(decision(r#"{"tool_name":"mcp__other__x"}"#), "deny");
        assert_eq!(decision(r#"{"tool_name":"mcp__coding__"}"#), "deny");
        assert_eq!(decision("not json"), "deny");
        assert_eq!(decision("{}"), "deny");
    }
}
