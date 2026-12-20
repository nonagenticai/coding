//! Security and dependency parity: deterministic rule validation, workspace source scanning,
//! dependency inventory and sandbox-config recommendations.
//!
//! Everything in this module states its limits: a rule match is not a proof of exploitability, a
//! clean rule scan does not prove a codebase is safe, and a scanner that cannot run in this
//! environment is reported as degraded/unavailable rather than as a passing check.
//!
//! This module is included from [`crate::routes::security`] with a `#[path]` attribute because the
//! crate root (owned by another wave) does not declare `pub mod security;` yet.

pub mod deps;
pub mod filters;
pub mod inline;
pub mod rules;
pub mod sandbox;
pub mod scan;
pub mod store;
