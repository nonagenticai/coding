//! Contract scanning job kind (`contract`) in the runner Pod.
//!
//! The `contract` kind runs in the runner Pod over the materialised source tree, because it
//! parses untrusted source. This module is the public surface: the closed typed input
//! ([`ContractSpec`]), mode validation and the bounded pure-Rust evaluators that produce the
//! `coding.contracts/1` report ([`Report`]):
//!
//! * [`check`] — client calls (Python, TS/JS/Svelte) vs. FastAPI/OpenAPI routes and schemas.
//! * [`dead_surface`] — declared routes vs. attributed consumers, allowlist and ratchet.
//! * [`flow`] — declared producer/consumer model field compatibility.
//! * [`graphql`] — GraphQL operation documents vs. an SDL schema.
//!
//! Everything is pure Rust parsing: no network, no LLM, no shell, no subprocess.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub mod check;
pub mod dead_surface;
pub mod flow;
pub mod graphql;
pub mod openapi;
pub mod paths;
pub mod python_client;
pub mod python_routes;
pub mod report;
pub mod scan;
pub mod ts;
pub mod types;

pub use report::{CONTRACT_SCHEMA, Report};

/// The most relative paths a contract spec may name.
pub const MAX_CONTRACT_PATHS: usize = 100;
/// The largest relative path accepted by a contract spec.
pub const MAX_CONTRACT_PATH_BYTES: usize = 512;

/// Which contract family a `contract` job evaluates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContractMode {
    /// Check implemented HTTP, CLI and UI behaviour against a declared contract.
    Check,
    /// Detect declared but unused (dead) public surface.
    DeadSurface,
    /// Check declared request/response flows.
    Flow,
    /// Check a `GraphQL` schema against its declared contract.
    Graphql,
}

impl ContractMode {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::DeadSurface => "dead_surface",
            Self::Flow => "flow",
            Self::Graphql => "graphql",
        }
    }

    /// Every accepted mode, in catalog order.
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[Self::Check, Self::DeadSurface, Self::Flow, Self::Graphql]
    }

    /// Parse a wire spelling.
    #[must_use]
    pub fn from_str_value(value: &str) -> Option<Self> {
        match value {
            "check" => Some(Self::Check),
            "dead_surface" => Some(Self::DeadSurface),
            "flow" => Some(Self::Flow),
            "graphql" => Some(Self::Graphql),
            _ => None,
        }
    }
}

/// The closed input of a `contract` job. `deny_unknown_fields` keeps a caller from smuggling a
/// field this contract does not name into the stored jsonb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractSpec {
    /// The contract family to evaluate.
    pub mode: ContractMode,
    /// Relative source paths the contract covers; empty means the whole tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// Mode-specific validation of a contract spec (bounds and safe relative paths).
///
/// # Errors
///
/// A message naming the first broken rule.
pub fn validate_spec(spec: &ContractSpec) -> Result<(), String> {
    if spec.paths.len() > MAX_CONTRACT_PATHS {
        return Err(format!(
            "input.contract.paths carries {} entries, over the {MAX_CONTRACT_PATHS}-path cap",
            spec.paths.len()
        ));
    }
    let mut seen: Vec<&str> = Vec::with_capacity(spec.paths.len());
    for path in &spec.paths {
        validate_relative_path(path)?;
        if seen.contains(&path.as_str()) {
            return Err(format!("input.contract.paths repeats path {path:?}"));
        }
        seen.push(path.as_str());
    }
    // Every mode uses the same bounded scan scope; `mode` is a closed enum, so only the caller's
    // path list carries unbounded input today.
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_CONTRACT_PATH_BYTES {
        return Err(format!(
            "input.contract.paths entry must be 1..={MAX_CONTRACT_PATH_BYTES} characters"
        ));
    }
    if path.contains('\0') || path.contains('\\') {
        return Err(format!(
            "input.contract.paths entry {path:?} is not a relative POSIX path"
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(format!(
            "input.contract.paths entry {path:?} is not a relative path"
        ));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!(
                "input.contract.paths entry {path:?} escapes the source tree"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_spec_accepts_empty_and_relative_paths() {
        let spec = ContractSpec {
            mode: ContractMode::Check,
            paths: vec!["src".to_owned(), "api/routes.py".to_owned()],
        };
        assert!(validate_spec(&spec).is_ok());
        let empty = ContractSpec {
            mode: ContractMode::DeadSurface,
            paths: Vec::new(),
        };
        assert!(validate_spec(&empty).is_ok());
    }

    #[test]
    fn validate_spec_rejects_escaping_and_excess_paths() {
        for bad in ["/etc/passwd", "../x", "a/../b", "a//b", "a/", "a\\b"] {
            let spec = ContractSpec {
                mode: ContractMode::Check,
                paths: vec![bad.to_owned()],
            };
            assert!(validate_spec(&spec).is_err(), "{bad:?} must be rejected");
        }
        let spec = ContractSpec {
            mode: ContractMode::Check,
            paths: vec!["src".to_owned(); MAX_CONTRACT_PATHS + 1],
        };
        assert!(validate_spec(&spec).is_err());
    }

    #[test]
    fn contract_spec_denies_unknown_fields() {
        let raw = r#"{"mode":"check","paths":["src"],"bogus":1}"#;
        assert!(serde_json::from_str::<ContractSpec>(raw).is_err());
        let ok = r#"{"mode":"dead_surface","paths":["src"]}"#;
        let parsed: ContractSpec = serde_json::from_str(ok).expect("valid spec");
        assert_eq!(parsed.mode, ContractMode::DeadSurface);
    }
}
