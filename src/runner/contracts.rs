//! Runner-side execution of the `contract` job kind.
//!
//! The evaluator ([`crate::contracts::scan`]) is pure Rust and runs in-process over the
//! materialised source tree. The full `coding.contracts/1` report is attached to the result
//! check: violations and warnings become structured [`Finding`] items, and the versioned report
//! JSON is carried in the check's `output_tail` because [`RunnerResult`] has no dedicated
//! `contracts` field in this wave. The smallest integration for the result contract owner is to
//! add `pub contracts: Option<crate::contracts::Report>` to [`RunnerResult`] (with a `with_contracts`
//! helper and a `bounded_line` trim) and copy the report there instead of `output_tail`.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::contracts::ContractSpec;
use crate::contracts::report::{Report, Violation};
use crate::contracts::scan;
use crate::runner::result::{
    Check, CheckStatus, Finding, Findings, MAX_CHECK_OUTPUT_BYTES, RunnerResult, Status,
};

/// Execute one `contract` job over every materialised unit and attach the result.
#[must_use]
pub fn execute(
    spec: &ContractSpec,
    units: &[(Option<String>, PathBuf)],
    mut result: RunnerResult,
) -> RunnerResult {
    if units.is_empty() {
        result.status = Status::InvalidSpec;
        "kind contract needs a materialised source tree".clone_into(&mut result.summary);
        return result;
    }
    let started = tokio::time::Instant::now();
    let mut all_passed = true;
    let mut summaries: Vec<String> = Vec::new();
    for (name, dir) in units {
        let report = scan::run(dir, spec);
        let duration_ms = elapsed_ms(started);
        let passed = report.is_passed();
        all_passed &= passed;
        summaries.push(summary_line(&report));
        result.checks.push(check_from_report(
            name.clone(),
            &report,
            duration_ms,
            passed,
        ));
    }
    result.status = if all_passed {
        Status::Succeeded
    } else {
        Status::Failed
    };
    result.summary = summaries.join("; ");
    result
}

fn elapsed_ms(started: tokio::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn check_from_report(
    source: Option<String>,
    report: &Report,
    duration_ms: u64,
    passed: bool,
) -> Check {
    let mut items: Vec<Finding> = Vec::new();
    for violation in report.violations.iter().chain(report.warnings.iter()) {
        items.push(finding_from_violation(violation));
    }
    let findings = Findings::bounded(items);
    Check {
        source,
        name: {
            let mode = &report.mode;
            format!("contract.{mode}")
        },
        status: if passed {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        exit_code: None,
        duration_ms,
        // The versioned report travels in the check's output field until the result struct
        // exposes a dedicated `contracts` field. It is bounded to the documented 32 KiB check
        // output window so the final NDJSON line stays parseable.
        output_tail: Some(report.bounded_json(MAX_CHECK_OUTPUT_BYTES)),
        findings: Some(findings),
        reason: None,
    }
}

fn finding_from_violation(violation: &Violation) -> Finding {
    let location = violation.client.as_ref().or(violation.server.as_ref());
    Finding {
        id: {
            let kind = &violation.kind;
            format!("contract.{kind}")
        },
        title: violation.message.clone(),
        severity: Some(
            if violation.severity == "FAIL" {
                "high"
            } else {
                "medium"
            }
            .to_owned(),
        ),
        path: location.map(|location| location.file.clone()),
        line: location.and_then(|location| location.line),
        package: None,
        version: None,
        latest_version: None,
        fixed_version: None,
    }
}

/// One-line human summary for the runner result.
#[must_use]
pub fn summary_line(report: &Report) -> String {
    let mut text = format!(
        "contract {}: {} ({} violations, {} warnings, {} parse errors",
        report.mode,
        report.status,
        report.summary.violations,
        report.summary.warnings,
        report.summary.parse_errors
    );
    match report.mode.as_str() {
        "check" => {
            let _ = write!(
                text,
                ", {} client calls, {} routes, {} parse",
                report.summary.client_calls,
                report.summary.service_routes,
                report.summary.parse_errors
            );
        }
        "dead_surface" => {
            let _ = write!(
                text,
                ", {} declared, {} consumed, {} allowlisted, {} dead, {} supergraph-only",
                report.summary.declared_routes,
                report.summary.consumed,
                report.summary.allowlisted,
                report.summary.dead,
                report.summary.supergraph_only
            );
        }
        "flow" => {
            let _ = write!(
                text,
                ", {} flows, {} edges",
                report.summary.flows, report.summary.edges
            );
        }
        "graphql" => {
            let _ = write!(
                text,
                ", {} documents, {} schema types",
                report.summary.gql_documents, report.summary.schema_types
            );
        }
        _ => {}
    }
    text.push(')');
    if report.summary.truncated {
        text.push_str(" [report truncated]");
    }
    text
}
