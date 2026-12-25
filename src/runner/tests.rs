//! Deterministic `tests` analysis family (`coding.tests/1`).
//!
//! Evaluates a tri-state coverage threshold gate (lines/functions/branches, advisory by default),
//! patch coverage on the shared `changed.changed_lines` ranges over the bounded per-file
//! line-hit maps the coverage parsers retain, a read-time coverage delta against a base report,
//! and test-quality rules (skipped/ignored/xfail tests, assertion-free tests, changed source
//! files with no mapped test and caller-supplied flaky test names). Missing inputs are
//! `indeterminate`/`not_computed` with a reason — the runner Pod has no service database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::domain::{
    AnalyzeScope, ChangedLineRange, ChangedSpec, CoverageFormat, CoverageInput, TestsOptions,
};
use crate::intelligence::{EdgeKind, NodeKind, graph};
use crate::runner::analysis::{
    MAX_ANALYSIS_WALK_FILES, MAX_ANALYZE_FILE_BYTES, ScopeFilter, collect_source_files,
};
use crate::runner::clean_code::{canonical_family_findings, findings_artifact, severity_histogram};
use crate::runner::coverage::{
    self, CoverageMetric, CoverageReport, CoverageTotals, LineHitCapability, MAX_COVERAGE_FILES,
};
use crate::runner::result::{
    FamilyCheck, FamilyCheckStatus, FamilyCoverage, FamilyCoveragePartition, FamilyFinding,
    ReportArtifact, TESTS_CONTRACT, TESTS_ENGINE_NAME, TESTS_ENGINE_VERSION, TestsCoverageDelta,
    TestsEngine, TestsGate, TestsGateMetric, TestsMetrics, TestsPatchCoverage, TestsReport,
};
use crate::symbols;
use crate::workspace::Tree;

/// Maximum eligible files the tests family reads from one tree.
pub const MAX_TESTS_FILES: usize = 5_000;
/// Maximum findings returned in one tests report.
pub const MAX_TESTS_FINDINGS: usize = 100;
/// Maximum changed lines inspected for patch coverage before reporting `indeterminate`.
const MAX_PATCH_LINES: u64 = 20_000;
/// Maximum source bytes the family reads from one tree.
const MAX_TESTS_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;

static PY_SKIP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@(?:pytest\.mark\.(?:skip|skipif|xfail)\b|unittest\.skip(?:If)?\b|skip\b)")
        .expect("py skip")
});
static PY_SKIP_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:pytest\.skip|unittest\.skipTest|self\.skipTest)\s*\(").expect("py skip call")
});
static JS_SKIP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:it|test|describe)\.skip\s*\(|\b(?:xit|xtest|xdescribe)\s*\(|\btest\.todo\s*\(",
    )
    .expect("js skip")
});
static GO_SKIP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bt\.Skip(?:f|Now)?\s*\(").expect("go skip"));

const ASSERTION_TOKENS: &[&str] = &[
    "assert",
    "expect(",
    "assert_eq!",
    "assert_ne!",
    "assert!",
    "panic!",
    "t.Error",
    "t.Fatal",
    "t.Fail",
    "should",
    "require.",
    "Assert.",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
}

fn source_lang(path: &str) -> Option<TestLang> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let extension = name
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    Some(match extension.as_str() {
        "rs" => TestLang::Rust,
        "py" => TestLang::Python,
        "js" | "jsx" | "mjs" | "cjs" => TestLang::JavaScript,
        "ts" | "mts" | "cts" => TestLang::TypeScript,
        "tsx" => TestLang::Tsx,
        "go" => TestLang::Go,
        "c" | "h" => TestLang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => TestLang::Cpp,
        "java" => TestLang::Java,
        "cs" => TestLang::CSharp,
        _ => return None,
    })
}

fn clamp_evidence(text: &str) -> String {
    text.chars().take(MAX_EVIDENCE_CHARS).collect()
}

#[allow(clippy::too_many_arguments)] // reason: one constructor for the shared finding record.
fn finding(
    rule: &str,
    severity: &str,
    message: String,
    path: &str,
    start_line: u32,
    end_line: u32,
    evidence: Option<String>,
    hint: String,
) -> FamilyFinding {
    FamilyFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message,
        path: path.to_owned(),
        start_line,
        end_line,
        evidence: evidence.map(|text| clamp_evidence(&text)),
        heuristic: false,
        hint,
    }
}

enum CoverageEval {
    Absent,
    Uncomputed(String),
    Computed(CoverageReport),
}

fn evaluate_coverage_input(input: &CoverageInput) -> CoverageEval {
    if let Some(text) = &input.report {
        let Some(format) = input.format else {
            return CoverageEval::Uncomputed(
                "coverage.format is required when coverage.report is set".to_owned(),
            );
        };
        let parsed = match format {
            CoverageFormat::Lcov => coverage::parse_lcov(text),
            CoverageFormat::PytestJson => coverage::parse_pytest_json(text),
            CoverageFormat::LlvmCovJson => coverage::parse_llvm_cov_json(text),
            CoverageFormat::GoCoverprofile => coverage::parse_go_coverprofile(text),
            CoverageFormat::IstanbulJson => coverage::parse_istanbul_json(text),
            CoverageFormat::Jacoco => coverage::parse_jacoco_xml(text),
            CoverageFormat::Cobertura => coverage::parse_cobertura_xml(text),
            CoverageFormat::Gcovr => coverage::parse_gcovr_xml(text),
        };
        if !parsed.computed {
            return CoverageEval::Uncomputed(
                parsed
                    .error
                    .unwrap_or_else(|| "coverage report could not be parsed".to_owned()),
            );
        }
        return CoverageEval::Computed(parsed);
    }
    if input.is_empty() {
        return CoverageEval::Uncomputed(
            "coverage input sets neither report nor coverage_lines/coverage_pct".to_owned(),
        );
    }
    let mut totals = CoverageTotals::default();
    if let Some(lines) = &input.coverage_lines {
        totals.lines = Some(CoverageMetric::new(lines.covered, lines.total));
    } else if let Some(pct) = input.coverage_pct {
        totals.lines = Some(CoverageMetric::new(u64::from(pct), 100));
    }
    if let Some(bp) = input.functions_bp {
        totals.functions = Some(CoverageMetric::new(u64::from(bp), 10_000));
    }
    if let Some(bp) = input.branches_bp {
        totals.branches = Some(CoverageMetric::new(u64::from(bp), 10_000));
    }
    CoverageEval::Computed(CoverageReport {
        computed: true,
        error: None,
        files: Vec::new(),
        totals,
        files_clipped: false,
        line_hit_capability: LineHitCapability::Unavailable,
        line_hits_truncated: false,
    })
}

fn metric_bp(metric: &CoverageMetric) -> u32 {
    if metric.total == 0 {
        return 10_000;
    }
    let scaled = metric
        .covered
        .saturating_mul(10_000)
        .saturating_add(metric.total / 2);
    u32::try_from((scaled / metric.total).min(10_000)).unwrap_or(10_000)
}

fn coverage_metrics(report: &CoverageReport) -> (Option<u32>, Option<u32>, Option<u32>) {
    (
        report.totals.lines.as_ref().map(metric_bp),
        report.totals.functions.as_ref().map(metric_bp),
        report.totals.branches.as_ref().map(metric_bp),
    )
}

fn evaluate_gate(
    options: &TestsOptions,
    eval: &CoverageEval,
    observed: (Option<u32>, Option<u32>, Option<u32>),
) -> TestsGate {
    let enforced = options.enforced;
    match eval {
        CoverageEval::Absent => TestsGate {
            enforced,
            verdict: "indeterminate".to_owned(),
            reason: Some("coverage input not supplied".to_owned()),
            metrics: Vec::new(),
        },
        CoverageEval::Uncomputed(reason) => TestsGate {
            enforced,
            verdict: "indeterminate".to_owned(),
            reason: Some(reason.clone()),
            metrics: Vec::new(),
        },
        CoverageEval::Computed(_) => {
            let configured = [
                ("lines", options.thresholds.lines_bp, observed.0),
                ("functions", options.thresholds.functions_bp, observed.1),
                ("branches", options.thresholds.branches_bp, observed.2),
            ];
            let mut gate_metrics = Vec::new();
            let mut failed = false;
            let mut indeterminate: Option<String> = None;
            for (label, threshold_opt, value) in configured {
                let Some(threshold_bp) = threshold_opt else {
                    continue;
                };
                let (verdict, passed) = if let Some(value_bp) = value {
                    let passed = value_bp >= threshold_bp;
                    if !passed {
                        failed = true;
                    }
                    (
                        if passed { "pass" } else { "fail" }.to_owned(),
                        Some(passed),
                    )
                } else {
                    if indeterminate.is_none() {
                        indeterminate = Some(format!(
                            "coverage metric {label} is absent; threshold {threshold_bp} bp \
                             cannot be evaluated"
                        ));
                    }
                    ("indeterminate".to_owned(), None)
                };
                gate_metrics.push(TestsGateMetric {
                    metric: label.to_owned(),
                    value_bp: value,
                    threshold_bp,
                    passed,
                    verdict,
                });
            }
            if let Some(reason) = indeterminate {
                TestsGate {
                    enforced,
                    verdict: "indeterminate".to_owned(),
                    reason: Some(reason),
                    metrics: gate_metrics,
                }
            } else if failed {
                TestsGate {
                    enforced,
                    verdict: "fail".to_owned(),
                    reason: None,
                    metrics: gate_metrics,
                }
            } else {
                TestsGate {
                    enforced,
                    verdict: "pass".to_owned(),
                    reason: None,
                    metrics: gate_metrics,
                }
            }
        }
    }
}

fn normalize_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .to_owned()
}

fn paths_match(file_path: &str, changed_path: &str) -> bool {
    let file = normalize_path(file_path);
    let changed = normalize_path(changed_path);
    file == changed
        || file.ends_with(&format!("/{changed}"))
        || changed.ends_with(&format!("/{file}"))
}

#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one ordered evaluation over coverage, patch, delta and quality checks.
fn evaluate_patch_coverage(
    options: &TestsOptions,
    eval: &CoverageEval,
    ranges: &[ChangedLineRange],
    findings: &mut Vec<FamilyFinding>,
) -> TestsPatchCoverage {
    let report = match eval {
        CoverageEval::Absent => {
            return TestsPatchCoverage::not_computed(
                "coverage report unavailable: coverage input not supplied",
            );
        }
        CoverageEval::Uncomputed(reason) => {
            return TestsPatchCoverage::not_computed(format!(
                "coverage report unavailable: {reason}"
            ));
        }
        CoverageEval::Computed(report) => report,
    };
    if ranges.is_empty() {
        return TestsPatchCoverage::not_computed("changed_lines not supplied");
    }
    if report.line_hit_capability == LineHitCapability::Unavailable {
        let format_label = options
            .coverage
            .as_ref()
            .and_then(|input| input.format)
            .map_or("coverage input", CoverageFormat::as_str);
        return TestsPatchCoverage::indeterminate(format!(
            "{format_label} carries no per-line hit data; supply a format with line hits \
             (lcov, pytest_json, llvm_cov_json, go_coverprofile, jacoco, cobertura, gcovr or \
             istanbul coverage-final.json)"
        ));
    }
    if report.files_clipped {
        return TestsPatchCoverage::indeterminate(format!(
            "coverage file list clipped at the {MAX_COVERAGE_FILES}-file cap"
        ));
    }
    if report.line_hits_truncated {
        return TestsPatchCoverage::indeterminate("line-hit map truncated at the per-file cap");
    }
    let mut covered_lines: u64 = 0;
    let mut total_lines: u64 = 0;
    let mut patch_findings: Vec<FamilyFinding> = Vec::new();
    let mut exceeded = false;
    'ranges: for range in ranges {
        let file = report
            .files
            .iter()
            .find(|file| paths_match(&file.path, &range.path));
        let mut line = range.start_line;
        loop {
            if total_lines >= MAX_PATCH_LINES {
                exceeded = true;
                break 'ranges;
            }
            total_lines = total_lines.saturating_add(1);
            let hit = file
                .and_then(|file| file.line_hits.as_ref())
                .is_some_and(|map| map.is_covered(line));
            if hit {
                covered_lines = covered_lines.saturating_add(1);
            } else {
                patch_findings.push(finding(
                    "patch_coverage",
                    "warning",
                    format!("Changed line {}:{line} has no test hit", range.path),
                    &range.path,
                    line,
                    line,
                    None,
                    format!("Add a test exercising line {line} of {}.", range.path),
                ));
            }
            if line >= range.end_line || line == u32::MAX {
                break;
            }
            line += 1;
        }
    }
    if exceeded {
        return TestsPatchCoverage::indeterminate(format!(
            "changed line ranges exceed the {MAX_PATCH_LINES}-line patch cap"
        ));
    }
    let count = u64::try_from(patch_findings.len()).unwrap_or(u64::MAX);
    findings.extend(patch_findings);
    TestsPatchCoverage {
        status: "computed".to_owned(),
        reason: None,
        covered_lines,
        total_lines,
        findings: count,
    }
}

fn evaluate_delta(
    options: &TestsOptions,
    eval: &CoverageEval,
    observed: (Option<u32>, Option<u32>, Option<u32>),
) -> TestsCoverageDelta {
    let Some(base_input) = &options.base_coverage else {
        return TestsCoverageDelta::not_computed("base_coverage not supplied");
    };
    match eval {
        CoverageEval::Absent => {
            return TestsCoverageDelta::not_computed("current coverage input not supplied");
        }
        CoverageEval::Uncomputed(reason) => {
            return TestsCoverageDelta::not_computed(format!(
                "current coverage unavailable: {reason}"
            ));
        }
        CoverageEval::Computed(_) => {}
    }
    let base = match evaluate_coverage_input(base_input) {
        CoverageEval::Computed(base_report) => base_report,
        CoverageEval::Uncomputed(reason) => {
            return TestsCoverageDelta::not_computed(format!(
                "base coverage unavailable: {reason}"
            ));
        }
        CoverageEval::Absent => return TestsCoverageDelta::not_computed("base_coverage is empty"),
    };
    let base_observed = coverage_metrics(&base);
    let delta = |cur_val: Option<u32>, base_val: Option<u32>| match (cur_val, base_val) {
        (Some(cur_bp), Some(base_bp)) => Some(i64::from(cur_bp) - i64::from(base_bp)),
        _ => None,
    };
    TestsCoverageDelta {
        status: "computed".to_owned(),
        reason: None,
        lines_delta_bp: delta(observed.0, base_observed.0),
        functions_delta_bp: delta(observed.1, base_observed.1),
        branches_delta_bp: delta(observed.2, base_observed.2),
    }
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let directory = segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|segment| matches!(*segment, "tests" | "test" | "__tests__"));
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    directory
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
}

fn stem_of(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    let mut stem = base.split('.').next().unwrap_or(base).to_ascii_lowercase();
    if let Some(rest) = stem.strip_prefix("test_") {
        stem = rest.to_owned();
    }
    if let Some(rest) = stem.strip_suffix("_test") {
        stem = rest.to_owned();
    }
    if let Some(rest) = stem.strip_suffix("_spec") {
        stem = rest.to_owned();
    }
    stem
}

fn scan_skipped_tests(
    path: &str,
    lang: TestLang,
    lines: &[&str],
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut TestsMetrics,
) {
    for (index, raw) in lines.iter().copied().enumerate() {
        let trimmed = raw.trim();
        let skipped = match lang {
            TestLang::Python => PY_SKIP_RE.is_match(trimmed) || PY_SKIP_CALL_RE.is_match(trimmed),
            TestLang::Rust => trimmed.starts_with("#[ignore"),
            TestLang::JavaScript | TestLang::TypeScript | TestLang::Tsx => {
                JS_SKIP_RE.is_match(trimmed)
            }
            TestLang::Go => GO_SKIP_RE.is_match(trimmed),
            TestLang::C | TestLang::Cpp | TestLang::Java | TestLang::CSharp => false,
        };
        if skipped {
            let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
            metrics.skipped_tests = metrics.skipped_tests.saturating_add(1);
            findings.push(finding(
                "skipped_test",
                "warning",
                format!(
                    "Test is skipped or ignored ({})",
                    trimmed.chars().take(60).collect::<String>()
                ),
                path,
                line_no,
                line_no,
                Some(trimmed.to_owned()),
                "Enable the test or delete it with a reason instead of skipping.".to_owned(),
            ));
        }
    }
}

fn is_test_function(lang: TestLang, lines: &[&str], name: &str, start_line: u32) -> bool {
    match lang {
        TestLang::Python => name.starts_with("test_") || name == "test",
        TestLang::Go => name.starts_with("Test"),
        TestLang::Rust => {
            let start = usize::try_from(start_line).unwrap_or(1).saturating_sub(1);
            let from = start.saturating_sub(4);
            lines[from..start.min(lines.len())].iter().any(|text_line| {
                text_line.contains("#[test]")
                    || text_line.contains("::test")
                    || text_line.contains("test]")
            })
        }
        TestLang::JavaScript
        | TestLang::TypeScript
        | TestLang::Tsx
        | TestLang::C
        | TestLang::Cpp
        | TestLang::Java
        | TestLang::CSharp => false,
    }
}

fn scan_assertion_free(
    path: &str,
    lang: TestLang,
    text: &str,
    lines: &[&str],
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut TestsMetrics,
) {
    let mut outline = symbols::Outline::default();
    symbols::parse_file_complete(path, text, &mut outline);
    for symbol in &outline.symbols {
        if !matches!(symbol.kind.as_str(), "function" | "method") {
            continue;
        }
        if !is_test_function(lang, lines, &symbol.name, symbol.start_line) {
            continue;
        }
        let start = usize::try_from(symbol.start_line)
            .ok()
            .and_then(|line| line.checked_sub(1))
            .unwrap_or(0);
        let end = usize::try_from(symbol.end_line)
            .unwrap_or(lines.len())
            .min(lines.len());
        if start >= end {
            continue;
        }
        let body = lines[start..end].join("\n");
        if ASSERTION_TOKENS.iter().any(|token| body.contains(token)) {
            continue;
        }
        metrics.assertion_free_tests = metrics.assertion_free_tests.saturating_add(1);
        findings.push(finding(
            "assertion_free",
            "warning",
            format!("Test function `{}` makes no assertion", symbol.name),
            path,
            symbol.start_line,
            symbol.end_line,
            Some(format!("{}: {} lines", symbol.name, end - start)),
            format!(
                "Add an assertion to `{}` so the test can fail.",
                symbol.name
            ),
        ));
    }
}

/// Run the `tests` family over one materialised tree.
///
/// # Errors
///
/// A message when the request's analyze scope globs fail to compile.
#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one linear scan, coverage evaluation and report assembly.
pub(crate) fn analyze(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &TestsOptions,
    changed: Option<&ChangedSpec>,
) -> Result<(TestsReport, Option<ReportArtifact>), String> {
    let filter = ScopeFilter::from_scope(scope)?;
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    let mut partition = FamilyCoveragePartition::default();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut bytes_read: u64 = 0;
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    for relative in paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        if !filter.in_scope(&relative) {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        if source_lang(&relative).is_none() {
            partition.files_skipped.unsupported_language = partition
                .files_skipped
                .unsupported_language
                .saturating_add(1);
            continue;
        }
        if usize::try_from(partition.files_analyzed).unwrap_or(usize::MAX) >= MAX_TESTS_FILES {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let path = dir.join(&relative);
        let Ok(metadata) = std::fs::metadata(&path) else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        if metadata.len() > file_byte_cap {
            partition.files_skipped.too_large = partition.files_skipped.too_large.saturating_add(1);
            continue;
        }
        if bytes_read.saturating_add(metadata.len()) > MAX_TESTS_BYTES {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        bytes_read = bytes_read.saturating_add(metadata.len());
        partition.files_analyzed = partition.files_analyzed.saturating_add(1);
        files.insert(relative, text);
    }
    debug_assert!(
        partition.partition_valid(),
        "tests coverage partition invariant violated: {partition:?}"
    );
    let scan_complete = partition.files_skipped.cap == 0
        && partition.files_skipped.unreadable == 0
        && partition.files_skipped.too_large == 0
        && !walk_truncated;
    let scan_status = if scan_complete {
        FamilyCheckStatus::Computed
    } else {
        FamilyCheckStatus::Unverified
    };
    let scan_reason = if scan_complete {
        None
    } else {
        Some(format!(
            "coverage incomplete: {} of {} eligible files were not analyzed",
            partition.files_skipped.total(),
            partition.files_eligible
        ))
    };

    let mut findings: Vec<FamilyFinding> = Vec::new();
    let mut metrics = TestsMetrics {
        files_analyzed: partition.files_analyzed,
        ..TestsMetrics::default()
    };

    // Test-quality scanning over the tree.
    for (path, text) in &files {
        let Some(lang) = source_lang(path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        scan_skipped_tests(path, lang, &lines, &mut findings, &mut metrics);
        scan_assertion_free(path, lang, text, &lines, &mut findings, &mut metrics);
    }

    // Coverage gate, patch coverage and delta.
    let eval = match &options.coverage {
        Some(input) => evaluate_coverage_input(input),
        None => CoverageEval::Absent,
    };
    let observed = match &eval {
        CoverageEval::Computed(report) => coverage_metrics(report),
        _ => (None, None, None),
    };
    metrics.coverage_lines_bp = observed.0;
    metrics.coverage_functions_bp = observed.1;
    metrics.coverage_branches_bp = observed.2;
    let gate = evaluate_gate(options, &eval, observed);
    let changed_lines: &[ChangedLineRange] =
        changed.map_or(&[], |spec| spec.changed_lines.as_slice());
    let patch_coverage = evaluate_patch_coverage(options, &eval, changed_lines, &mut findings);
    metrics.patch_covered_lines = patch_coverage.covered_lines;
    metrics.patch_total_lines = patch_coverage.total_lines;
    let coverage_delta = evaluate_delta(options, &eval, observed);

    // Flaky tests from the caller-supplied list.
    let flaky_check = if options.flaky_tests.is_empty() {
        FamilyCheck {
            name: "flaky_tests".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("flaky_tests not supplied".to_owned()),
        }
    } else {
        for name in &options.flaky_tests {
            let function = name.rsplit("::").next().unwrap_or(name);
            let path_hint = name.split_once("::").map(|(path, _)| path);
            let mut located: Option<(String, u32)> = None;
            'search: for (path, text) in &files {
                for (index, line) in text.lines().enumerate() {
                    if line.contains(function) {
                        let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
                        located = Some((path.clone(), line_no));
                        break 'search;
                    }
                }
            }
            let (path, line) =
                located.unwrap_or_else(|| (path_hint.unwrap_or(name.as_str()).to_owned(), 1));
            metrics.flaky_tests = metrics.flaky_tests.saturating_add(1);
            findings.push(finding(
                "flaky_test",
                "warning",
                format!("Test `{name}` is in the caller-supplied flaky list"),
                &path,
                line,
                line,
                Some(name.clone()),
                "Stabilise or fix the flaky test, or remove it from flaky_tests.".to_owned(),
            ));
        }
        FamilyCheck {
            name: "flaky_tests".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };

    // Source changed with no mapped test.
    let untested_check = if changed_lines.is_empty() {
        FamilyCheck {
            name: "untested_change".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("changed_lines not supplied".to_owned()),
        }
    } else {
        let mut changed_sources: BTreeMap<String, u32> = BTreeMap::new();
        for range in changed_lines {
            if is_test_path(&range.path) || !files.contains_key(&range.path) {
                continue;
            }
            changed_sources
                .entry(range.path.clone())
                .or_insert(range.start_line);
        }
        if !changed_sources.is_empty() {
            let graph_files: BTreeMap<&str, &str> = files
                .iter()
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let tree = Tree::new();
            let graph = graph::build(&tree, &graph_files);
            let mut node_path: BTreeMap<&str, &str> = BTreeMap::new();
            let mut test_nodes: BTreeSet<&str> = BTreeSet::new();
            let mut test_stems: BTreeSet<String> = BTreeSet::new();
            for node in &graph.nodes {
                if let Some(path) = node.path.as_deref() {
                    node_path.insert(node.id.as_str(), path);
                }
                if node.kind == NodeKind::Test {
                    test_nodes.insert(node.id.as_str());
                    if let Some(path) = node.path.as_deref() {
                        test_stems.insert(stem_of(path));
                    }
                }
            }
            let mut mapped: BTreeSet<String> = BTreeSet::new();
            for source in changed_sources.keys() {
                let stem = stem_of(source);
                if test_stems.contains(&stem) {
                    mapped.insert(source.clone());
                }
            }
            for edge in &graph.edges {
                if !matches!(
                    edge.kind,
                    EdgeKind::Calls | EdgeKind::Imports | EdgeKind::Verifies
                ) {
                    continue;
                }
                let from_test = test_nodes.contains(edge.from.as_str())
                    || node_path
                        .get(edge.from.as_str())
                        .is_some_and(|path| is_test_path(path))
                    || edge.from.strip_prefix("file:").is_some_and(is_test_path);
                let to_test = test_nodes.contains(edge.to.as_str())
                    || node_path
                        .get(edge.to.as_str())
                        .is_some_and(|path| is_test_path(path))
                    || edge.to.strip_prefix("file:").is_some_and(is_test_path);
                let from_path = node_path
                    .get(edge.from.as_str())
                    .copied()
                    .or_else(|| edge.from.strip_prefix("file:"));
                let to_path = node_path
                    .get(edge.to.as_str())
                    .copied()
                    .or_else(|| edge.to.strip_prefix("file:"));
                if from_test
                    && let Some(path) = to_path
                    && changed_sources.contains_key(path)
                {
                    mapped.insert(path.to_owned());
                }
                if to_test
                    && let Some(path) = from_path
                    && changed_sources.contains_key(path)
                {
                    mapped.insert(path.to_owned());
                }
            }
            for (source, line) in &changed_sources {
                if mapped.contains(source) {
                    continue;
                }
                findings.push(finding(
                    "untested_change",
                    "warning",
                    format!("Changed source file `{source}` has no mapped test"),
                    source,
                    *line,
                    *line,
                    None,
                    "Add a test that verifies the changed code or map an existing test to it."
                        .to_owned(),
                ));
            }
        }
        FamilyCheck {
            name: "untested_change".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };

    findings.sort_by(|left, right| {
        (
            left.path.as_str(),
            left.start_line,
            left.end_line,
            left.rule.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                right.path.as_str(),
                right.start_line,
                right.end_line,
                right.rule.as_str(),
                right.message.as_str(),
            ))
    });
    let findings_total = findings.len();
    let findings_truncated = findings_total > MAX_TESTS_FINDINGS;
    let severity_counts =
        severity_histogram(findings.iter().map(|finding| finding.severity.as_str()));
    let artifact = if findings_truncated {
        findings_artifact("tests", &canonical_family_findings(None, &findings))
    } else {
        None
    };
    findings.truncate(MAX_TESTS_FINDINGS);

    let gate_check = if gate.verdict == "indeterminate" {
        FamilyCheck {
            name: "coverage_gate".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: gate.reason.clone(),
        }
    } else {
        FamilyCheck {
            name: "coverage_gate".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };
    let patch_check = FamilyCheck {
        name: "patch_coverage".to_owned(),
        status: match patch_coverage.status.as_str() {
            "computed" => FamilyCheckStatus::Computed,
            "indeterminate" => FamilyCheckStatus::Unverified,
            _ => FamilyCheckStatus::NotComputed,
        },
        reason: patch_coverage.reason.clone(),
    };
    let delta_check = FamilyCheck {
        name: "coverage_delta".to_owned(),
        status: if coverage_delta.status == "computed" {
            FamilyCheckStatus::Computed
        } else {
            FamilyCheckStatus::NotComputed
        },
        reason: coverage_delta.reason.clone(),
    };
    let checks = vec![
        gate_check,
        patch_check,
        delta_check,
        FamilyCheck {
            name: "skipped_tests".to_owned(),
            status: scan_status,
            reason: scan_reason.clone(),
        },
        FamilyCheck {
            name: "assertion_free".to_owned(),
            status: scan_status,
            reason: scan_reason,
        },
        flaky_check,
        untested_check,
    ];

    Ok((
        TestsReport {
            engine: TestsEngine {
                name: TESTS_ENGINE_NAME,
                version: TESTS_ENGINE_VERSION,
                contract: TESTS_CONTRACT,
            },
            metrics,
            findings,
            findings_total,
            findings_truncated,
            coverage: FamilyCoverage {
                complete: scan_complete,
                partition,
            },
            checks,
            gate: Some(gate),
            patch_coverage,
            coverage_delta,
            severity_counts,
            findings_artifact: None,
        },
        artifact,
    ))
}
