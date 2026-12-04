//! The report kinds that read a materialised tree without a command plan.
//!
//! `crate_map` and `dependency_upgrade` both answer from what the tree declares (`uv.lock`,
//! `pyproject.toml`, `Cargo.lock`, `Cargo.toml`) and, for an outdated lookup, the crates.io
//! index. They run inside the Pod after the sources materialise and **before** the
//! profile-marker gate: the ecosystem is detected from the tree, not from `input.profile`, so a
//! Python repository sent as `rust` is still mapped.

use std::path::Path;

use tokio::time::Instant;

use crate::domain::JobKind;
use crate::runner::crate_map;
use crate::runner::exec::Cancellation;
use crate::runner::result::{Check, CheckStatus, CrateMapReport, Status};
use crate::runner::security::Tools;
use crate::runner::upgrade::{self, Ecosystem};

/// What running one report unit produced.
pub enum Outcome {
    /// The unit's report: its checks and/or crate maps, plus the verdict and summary it implies.
    Reports {
        /// The checks the unit ran (empty for a crate map).
        checks: Vec<Check>,
        /// The crate-map reports the unit produced (empty for an upgrade lookup).
        crate_maps: Vec<CrateMapReport>,
        /// One line a human can read without parsing.
        summary: String,
        /// The verdict this unit implies.
        status: Status,
    },
    /// Nothing here can be mapped or looked up; the job is `unsupported`, never green.
    Unsupported(String),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// Run one report kind for one materialised tree.
#[must_use]
pub async fn run_unit(
    tools: &Tools,
    kind: JobKind,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    match kind {
        JobKind::CrateMap => crate_map_outcome(dir, source),
        JobKind::DependencyUpgrade => {
            upgrade_outcome(tools, dir, source, target_dir, deadline, cancel).await
        }
        _ => Outcome::Unsupported(format!("kind {} is not a report kind", kind.as_str())),
    }
}

/// `crate_map`: the compiled-in mapping applied to the tree's direct dependencies.
fn crate_map_outcome(dir: &Path, source: Option<&str>) -> Outcome {
    match crate_map::build(dir, source) {
        Ok(report) => {
            let summary = crate_map_summary(&report);
            Outcome::Reports {
                checks: Vec::new(),
                crate_maps: vec![report],
                summary,
                status: Status::Succeeded,
            }
        }
        Err(reason) => Outcome::Unsupported(reason),
    }
}

/// `dependency_upgrade`: the outdated lookup for the tree's detected ecosystem.
async fn upgrade_outcome(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let Some(ecosystem) = Ecosystem::detect(dir) else {
        return Outcome::Unsupported(format!(
            "dependency_upgrade has no lookup for this tree: detected {}",
            describe_tree(dir)
        ));
    };
    match upgrade::outdated(tools, ecosystem, dir, source, target_dir, deadline, cancel).await {
        upgrade::Verdict::Checks(checks) => {
            let failed = checks
                .iter()
                .any(|check| check.status == CheckStatus::Failed);
            let findings: usize = checks
                .iter()
                .filter_map(|check| check.findings.as_ref())
                .map(|findings| findings.count)
                .sum();
            let status = if failed {
                Status::Failed
            } else {
                Status::Succeeded
            };
            let summary = match source {
                Some(name) if failed => {
                    format!("the outdated lookup did not complete in source {name:?}")
                }
                Some(name) => format!("{findings} outdated dependencies in source {name:?}"),
                None if failed => "the outdated lookup did not complete".to_owned(),
                None => format!("{findings} outdated dependencies"),
            };
            Outcome::Reports {
                checks,
                crate_maps: Vec::new(),
                summary,
                status,
            }
        }
        upgrade::Verdict::TimedOut(summary) => Outcome::TimedOut(summary),
        upgrade::Verdict::Cancelled(summary) => Outcome::Cancelled(summary),
    }
}

/// The one-line summary of a crate-map report.
fn crate_map_summary(report: &CrateMapReport) -> String {
    let source = report
        .source
        .as_deref()
        .map_or_else(String::new, |name| format!(" for source {name:?}"));
    let truncated = if report.truncated {
        " (report truncated)"
    } else {
        ""
    };
    format!(
        "mapped {} of {} direct packages to crates with map {}{source}{truncated}",
        report.mapped.len(),
        report.count,
        report.map_version
    )
}

/// A human name for what a tree is, for an `unsupported` summary.
fn describe_tree(dir: &Path) -> &'static str {
    if dir.join("package.json").is_file() {
        "a TypeScript/JavaScript tree (no dependency-upgrade lookup for it)"
    } else if dir.join("index.html").is_file() || has_extension(dir, "html") {
        "a static/HTML tree (no dependency-upgrade lookup for it)"
    } else if has_extension(dir, "sh") {
        "a shell tree (no dependency-upgrade lookup for it)"
    } else {
        "a tree with no uv.lock, pyproject.toml, Cargo.lock or Cargo.toml"
    }
}

fn has_extension(dir: &Path, extension: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
        })
    })
}
