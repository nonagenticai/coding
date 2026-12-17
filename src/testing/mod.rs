//! Testing and quality engine: static discovery, job-backed execution requests, durable suite
//! DAGs, test history/metrics/selection/flaky detection/recommendations, report parsers and the
//! quality score with persisted trends.

pub mod discovery;
pub mod history;
pub mod jobs;
pub mod parsers;
pub mod quality;
pub mod suites;
