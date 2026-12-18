//! Package and system-dependency operations over durable workspaces.
//!
//! The HTTP handlers and request/response structs live in [`crate::routes::packages`]; this
//! module holds manifest parsing/rewriting, the system-dependency mapping/detection and the
//! runtime that binds them to `workspace_store` and the existing job kinds.

#[path = "packages/manifest.rs"]
pub mod manifest;
#[path = "packages/runtime.rs"]
pub mod runtime;
#[path = "packages/system_deps.rs"]
pub mod system_deps;
