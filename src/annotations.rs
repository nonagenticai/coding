//! AI-boundary substrate: deterministic evidence bundles and append-only annotations.
//!
//! Nothing in this module calls an LLM, builds a prompt or runs an agent loop. Every evidence
//! bundle is a bounded, versioned (`coding.evidence/1`) JSON document of metrics, graph facts,
//! findings, source slices and citations, and every annotation is an append-only tenant-scoped
//! row attached to a workspace revision or a job.

#[path = "annotations/archimate.rs"]
pub mod archimate;
#[path = "annotations/bundle.rs"]
pub mod bundle;
#[path = "annotations/evidence_hunt.rs"]
pub mod evidence_hunt;
#[path = "annotations/evidence_insights.rs"]
pub mod evidence_insights;
#[path = "annotations/evidence_quality_testing.rs"]
pub mod evidence_quality_testing;
#[path = "annotations/evidence_structural.rs"]
pub mod evidence_structural;
#[path = "annotations/store.rs"]
pub mod store;
#[path = "annotations/types.rs"]
pub mod types;
#[path = "annotations/validate.rs"]
pub mod validate;

pub use evidence_hunt::bug_hunt;
pub use evidence_insights::insights;
pub use evidence_quality_testing::test_failure;
pub use evidence_structural::{architecture_classification, similarity};
pub use store::{create, delete, get, list, supersede};
