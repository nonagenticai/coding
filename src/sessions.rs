//! Interactive workspace sessions: opt-in, TTL-bounded sandbox Pods that hold one pinned
//! workspace revision across calls.
//!
//! The HTTP handlers and request/response structs live in [`crate::routes::sessions`]; this
//! module holds the session runtime, Kubernetes client, Postgres store and pure planning helpers.
//! It is included from the route module so the session surface compiles without changing the
//! crate's module list.

#[path = "sessions/exec_plan.rs"]
pub mod exec_plan;
#[path = "sessions/kube.rs"]
pub mod kube;
#[path = "sessions/model.rs"]
pub mod model;
#[path = "sessions/runtime.rs"]
pub mod runtime;
#[path = "sessions/store.rs"]
pub mod store;
