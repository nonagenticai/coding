//! Workspace-bound persistent dev container lifecycle (U10).
//!
//! One persistent Pod per workspace, bound to the workspace and its resolved dev-environment
//! spec (U9): `open`/`status`/`close`/`reopen` stay alive across calls (24 h idle / 7 days
//! maximum, torn down with the workspace), hold a real git checkout materialised from the
//! bounded server-side bare mirror with base history and no credentials, and `sync` returns the
//! checkout's changed files in the bounded gzip+base64 transport and can apply them as a
//! workspace revision with `expected_revision` and read-only-root protection.

pub mod exec;
pub mod exec_plan;
pub mod git_checkout;
pub mod protocol;
pub mod runtime;
pub mod services;
pub mod store;
