//! Bounded failure-log parsing and `JUnit`/TRX/Go-test/coverage report parsing.
//!
//! Structured reports reuse the runner's pure parsers ([`crate::runner::junit`] and
//! [`crate::runner::coverage`]) so the HTTP summary and a job result can never disagree. The
//! free-form failure-log parser is a bounded line matcher for common test-runner shapes; it
//! never claims to understand an arbitrary log.

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::AppError;
use crate::runner::coverage::{self, CoverageMetric, CoverageReport};
use crate::runner::junit;

/// Largest failure log accepted in one request.
pub(crate) const MAX_FAILURE_LOG_BYTES: usize = 512 * 1024;
/// Largest structured report text accepted in one request.
pub(crate) const MAX_REPORT_TEXT_BYTES: usize = 1024 * 1024;
/// Default failure limit.
pub(crate) const DEFAULT_FAILURE_LIMIT: u32 = 50;
/// Hard cap on failure entries.
pub(crate) const MAX_FAILURE_LIMIT: u32 = 200;
/// Longest message kept per failure entry.
const MAX_MESSAGE_BYTES: usize = 500;

/// Request body of `POST /api/testing/parse/failures`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseFailuresRequest {
    /// Captured test-run log text (at most 512 KiB).
    pub log: String,
    /// Maximum failure entries, 1..=200 (default 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One failure matched from a log.
#[derive(Debug, Serialize, ToSchema)]
pub struct FailureMatch {
    /// 1-based line number in the supplied log.
    pub line: u32,
    /// Matcher family (`rust_test_failure`, `pytest_failure`, `go_test_failure`, ...).
    pub kind: String,
    /// Test name when the line carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<String>,
    /// Bounded human message.
    pub message: String,
}

/// Response of `POST /api/testing/parse/failures`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParseFailuresResponse {
    /// Contract schema id.
    pub schema: String,
    /// Bytes of the supplied log.
    pub bytes: usize,
    /// Number of lines scanned.
    pub line_count: u32,
    /// Matched failures, bounded by `limit`.
    pub failures: Vec<FailureMatch>,
    /// Whether more failures matched than `limit` allowed.
    pub truncated: bool,
}

/// Parse failure lines from a captured log with bounded, documented matchers.
///
/// # Errors
///
/// `AppError::BadRequest` for an empty log or an out-of-range limit, `AppError::PayloadTooLarge`
/// when the log exceeds [`MAX_FAILURE_LOG_BYTES`].
pub(crate) fn parse_failures(
    req: &ParseFailuresRequest,
) -> Result<ParseFailuresResponse, AppError> {
    if req.log.is_empty() {
        return Err(AppError::BadRequest("log must not be empty".to_owned()));
    }
    if req.log.len() > MAX_FAILURE_LOG_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "log is {} bytes, over the {MAX_FAILURE_LOG_BYTES}-byte cap",
            req.log.len()
        )));
    }
    let limit = req.limit.unwrap_or(DEFAULT_FAILURE_LIMIT);
    if limit == 0 || limit > MAX_FAILURE_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_FAILURE_LIMIT}"
        )));
    }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut failures = Vec::new();
    let mut truncated = false;
    let mut line_count = 0u32;
    for (index, raw) in req.log.lines().enumerate() {
        line_count = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((kind, test, message)) = match_line(line) else {
            continue;
        };
        if failures.len() >= limit {
            truncated = true;
            break;
        }
        failures.push(FailureMatch {
            line: line_count,
            kind: kind.to_owned(),
            test,
            message: crate::intelligence::truncate(&message, MAX_MESSAGE_BYTES),
        });
    }
    Ok(ParseFailuresResponse {
        schema: "coding.testing.failures/1".to_owned(),
        bytes: req.log.len(),
        line_count,
        failures,
        truncated,
    })
}

fn match_line(line: &str) -> Option<(&'static str, Option<String>, String)> {
    if let Some(rest) = line.strip_prefix("test ")
        && let Some((name, _)) = rest.split_once(" ... FAILED")
    {
        let name = name.trim();
        if !name.is_empty() {
            return Some(("rust_test_failure", Some(name.to_owned()), line.to_owned()));
        }
    }
    if let Some(rest) = line.strip_prefix("--- FAIL:") {
        let name = rest.split_whitespace().next().unwrap_or("");
        return Some((
            "go_test_failure",
            (!name.is_empty()).then(|| name.to_owned()),
            line.to_owned(),
        ));
    }
    if let Some(rest) = line.strip_prefix("FAILED ") {
        let (target, message) = rest
            .split_once(" - ")
            .map_or((rest, rest), |(target, message)| (target, message));
        let target = target.trim();
        return Some((
            "pytest_failure",
            (!target.is_empty()).then(|| target.to_owned()),
            message.trim().to_owned(),
        ));
    }
    if let Some(rest) = line.strip_prefix("● ") {
        return Some(("js_test_failure", None, rest.trim().to_owned()));
    }
    if line.starts_with("FAIL ") && line.len() > 5 && !line.contains("FAILED") {
        let rest = line.trim_start_matches("FAIL ").trim();
        return Some((
            "js_suite_failure",
            (!rest.is_empty()).then(|| rest.to_owned()),
            line.to_owned(),
        ));
    }
    if line.starts_with("panic: ") {
        return Some(("go_panic", None, line.to_owned()));
    }
    if let Some(position) = line.find("panicked at ") {
        return Some(("panic", None, line[position..].trim().to_owned()));
    }
    if line.contains("AssertionError") || line.starts_with("Error:") || line.starts_with("ERROR:") {
        return Some(("error", None, line.to_owned()));
    }
    None
}

/// Request body of `POST /api/testing/parse/junit`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseJunitRequest {
    /// Report format: `junit` (default), `trx` or `go_test_json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Raw report text (at most 1 MiB).
    pub report: String,
    /// Optional named source echoed into the report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Step/check name recorded on the report (default `test`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
}

/// One structured failure in a parsed test report.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReportFailure {
    /// Test name.
    pub name: String,
    /// Source path or suite, when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Failure message (bounded by the runner parser).
    pub message: String,
}

/// Parsed structured test-report summary.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParsedTestReport {
    /// Named source, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Check/step name.
    pub check: String,
    /// Tests reported.
    pub total: usize,
    /// Tests passed.
    pub passed: usize,
    /// Tests failed or errored.
    pub failed: usize,
    /// Tests skipped/ignored.
    pub skipped: usize,
    /// Failing tests (bounded).
    pub failures: Vec<ReportFailure>,
    /// Whether the failure list is shorter than `failed`.
    pub truncated: bool,
}

impl From<crate::runner::result::TestReport> for ParsedTestReport {
    fn from(report: crate::runner::result::TestReport) -> Self {
        Self {
            source: report.source,
            check: report.check,
            total: report.total,
            passed: report.passed,
            failed: report.failed,
            skipped: report.skipped,
            failures: report
                .failures
                .into_iter()
                .map(|failure| ReportFailure {
                    name: failure.name,
                    path: failure.path,
                    message: failure.message,
                })
                .collect(),
            truncated: report.truncated,
        }
    }
}

/// Parse a JUnit/TRX/Go-test-JSON report with the runner's own parser.
///
/// # Errors
///
/// `AppError::PayloadTooLarge` for a report over 1 MiB and `AppError::BadRequest` for an unknown
/// format or unparseable report (`report_parse_failed`).
pub(crate) fn parse_junit(req: &ParseJunitRequest) -> Result<ParsedTestReport, AppError> {
    if req.report.len() > MAX_REPORT_TEXT_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "report is {} bytes, over the {MAX_REPORT_TEXT_BYTES}-byte cap",
            req.report.len()
        )));
    }
    let format = req.format.as_deref().unwrap_or("junit");
    let source = req.source.as_deref();
    let check = req.check.as_deref().unwrap_or("test");
    let report = match format {
        "junit" => junit::parse(&req.report, source, check),
        "trx" => junit::parse_trx(&req.report, source, check),
        "go_test_json" => junit::parse_go_test_json(&req.report, source, check),
        other => {
            return Err(AppError::BadRequest(format!(
                "unknown junit format {other:?}; expected junit, trx or go_test_json"
            )));
        }
    };
    report
        .map(ParsedTestReport::from)
        .map_err(|error| AppError::coded(StatusCode::BAD_REQUEST, "report_parse_failed", error))
}

/// Request body of `POST /api/testing/parse/coverage`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseCoverageRequest {
    /// Report format: `lcov`, `pytest_json`, `llvm_cov_json`, `go_coverprofile`,
    /// `istanbul_json`, `jacoco`, `cobertura` or `gcovr`.
    pub format: String,
    /// Raw coverage report text (at most 1 MiB).
    pub report: String,
}

/// One coverage metric in a parsed summary.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParsedMetric {
    /// Covered units.
    pub covered: u64,
    /// Total units.
    pub total: u64,
    /// Percentage, absent when total is zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
}

impl From<CoverageMetric> for ParsedMetric {
    fn from(metric: CoverageMetric) -> Self {
        Self {
            covered: metric.covered,
            total: metric.total,
            percent: metric.percent,
        }
    }
}

/// Per-file parsed coverage.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParsedFileCoverage {
    /// File path.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<ParsedMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<ParsedMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches: Option<ParsedMetric>,
}

/// Totals of a parsed coverage report.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParsedCoverageTotals {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<ParsedMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<ParsedMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches: Option<ParsedMetric>,
}

/// Parsed coverage summary.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParsedCoverage {
    /// Whether the report parsed into at least one file record.
    pub computed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub totals: ParsedCoverageTotals,
    pub files: Vec<ParsedFileCoverage>,
    pub files_clipped: bool,
}

impl From<CoverageReport> for ParsedCoverage {
    fn from(report: CoverageReport) -> Self {
        Self {
            computed: report.computed,
            error: report.error,
            totals: ParsedCoverageTotals {
                lines: report.totals.lines.map(ParsedMetric::from),
                functions: report.totals.functions.map(ParsedMetric::from),
                branches: report.totals.branches.map(ParsedMetric::from),
            },
            files: report
                .files
                .into_iter()
                .map(|file| ParsedFileCoverage {
                    path: file.path,
                    lines: file.lines.map(ParsedMetric::from),
                    functions: file.functions.map(ParsedMetric::from),
                    branches: file.branches.map(ParsedMetric::from),
                })
                .collect(),
            files_clipped: report.files_clipped,
        }
    }
}

/// Parse a coverage report with the runner's profile-independent pure parsers.
///
/// # Errors
///
/// `AppError::PayloadTooLarge` over 1 MiB and `AppError::BadRequest` for an unknown format.
pub(crate) fn parse_coverage(req: &ParseCoverageRequest) -> Result<ParsedCoverage, AppError> {
    if req.report.len() > MAX_REPORT_TEXT_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "report is {} bytes, over the {MAX_REPORT_TEXT_BYTES}-byte cap",
            req.report.len()
        )));
    }
    let report = match req.format.as_str() {
        "lcov" => coverage::parse_lcov(&req.report),
        "pytest_json" => coverage::parse_pytest_json(&req.report),
        "llvm_cov_json" => coverage::parse_llvm_cov_json(&req.report),
        "go_coverprofile" => coverage::parse_go_coverprofile(&req.report),
        "istanbul_json" => coverage::parse_istanbul_json(&req.report),
        "jacoco" => coverage::parse_jacoco_xml(&req.report),
        "cobertura" => coverage::parse_cobertura_xml(&req.report),
        "gcovr" => coverage::parse_gcovr_xml(&req.report),
        other => {
            return Err(AppError::BadRequest(format!(
                "unknown coverage format {other:?}; expected lcov, pytest_json, llvm_cov_json, \
                 go_coverprofile, istanbul_json, jacoco, cobertura or gcovr"
            )));
        }
    };
    Ok(ParsedCoverage::from(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_log_matchers_cover_common_runners() {
        let log = "test foo ... FAILED\n--- FAIL: TestBar (0.00s)\nFAILED tests/t.py::test_a - AssertionError: nope\n● Suite test\nthread panicked at src/lib.rs:1:1\n";
        let response = parse_failures(&ParseFailuresRequest {
            log: log.to_owned(),
            limit: Some(10),
        })
        .expect("parse");
        assert_eq!(response.failures.len(), 5);
        assert_eq!(response.failures[0].test.as_deref(), Some("foo"));
        assert_eq!(response.failures[1].test.as_deref(), Some("TestBar"));
        assert_eq!(
            response.failures[2].test.as_deref(),
            Some("tests/t.py::test_a")
        );
        assert_eq!(response.failures[2].message, "AssertionError: nope");
        assert_eq!(response.failures[3].kind, "js_test_failure");
        assert_eq!(response.failures[4].kind, "panic");
        let capped = parse_failures(&ParseFailuresRequest {
            log: log.to_owned(),
            limit: Some(1),
        })
        .expect("parse");
        assert_eq!(capped.failures.len(), 1);
        assert!(capped.truncated);
    }

    #[test]
    fn junit_and_coverage_parsers_reuse_runner() {
        let report = parse_junit(&ParseJunitRequest {
            format: None,
            report: "<testsuite><testcase classname=\"m\" name=\"ok\"/><testcase classname=\"m\" name=\"bad\"><failure message=\"boom\">t</failure></testcase></testsuite>".to_owned(),
            source: None,
            check: Some("nextest".to_owned()),
        })
        .expect("junit");
        assert_eq!(report.total, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.failures[0].name, "m::bad");
        let coverage = parse_coverage(&ParseCoverageRequest {
            format: "lcov".to_owned(),
            report: "SF:src/lib.rs\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n".to_owned(),
        })
        .expect("lcov");
        assert!(coverage.computed);
        assert_eq!(
            coverage.totals.lines.as_ref().and_then(|line| line.percent),
            Some(50.0)
        );
        assert!(
            parse_coverage(&ParseCoverageRequest {
                format: "nope".to_owned(),
                report: String::new(),
            })
            .is_err()
        );
    }
}
