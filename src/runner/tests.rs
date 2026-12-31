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
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Language, Node, Parser};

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
    Regex::new(r"\b(?:pytest\.(?:skip|xfail)|unittest\.skipTest|self\.skipTest)\s*\(")
        .expect("py skip call")
});
static C_TEST_MACRO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(TEST_F|TEST_P|TEST_CASE_METHOD|TEST_CASE|SCENARIO|BOOST_FIXTURE_TEST_CASE|BOOST_AUTO_TEST_CASE|TYPED_TEST_P|TYPED_TEST|START_TEST|TEST)\s*\(",
    )
    .expect("c test macro")
});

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
    "EXPECT_",
    "ASSERT_",
    "REQUIRE(",
    "REQUIRE_FALSE",
    "CHECK(",
    "CHECK_FALSE",
    "BOOST_CHECK",
    "BOOST_REQUIRE",
    "Should(",
    "verify(",
    "fail(",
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
            let has_threshold = options.thresholds.lines_bp.is_some()
                || options.thresholds.functions_bp.is_some()
                || options.thresholds.branches_bp.is_some();
            if !has_threshold {
                return TestsGate {
                    enforced,
                    verdict: "indeterminate".to_owned(),
                    reason: Some(
                        "no coverage thresholds configured; gate cannot be evaluated".to_owned(),
                    ),
                    metrics: Vec::new(),
                };
            }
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

#[derive(Debug)]
enum ChangedState {
    Present,
    NotSupplied,
    Unavailable(String),
}

struct ResolvedChanged {
    state: ChangedState,
    ranges: Vec<ChangedLineRange>,
    files: BTreeSet<String>,
}

impl ResolvedChanged {
    fn not_supplied() -> Self {
        Self {
            state: ChangedState::NotSupplied,
            ranges: Vec::new(),
            files: BTreeSet::new(),
        }
    }

    fn unavailable(reason: String) -> Self {
        Self {
            state: ChangedState::Unavailable(reason),
            ranges: Vec::new(),
            files: BTreeSet::new(),
        }
    }
}

fn resolve_changed(dir: &Path, changed: Option<&ChangedSpec>) -> ResolvedChanged {
    let Some(spec) = changed else {
        return ResolvedChanged::not_supplied();
    };
    if !spec.changed_lines.is_empty() {
        let files = spec
            .changed_lines
            .iter()
            .map(|range| range.path.clone())
            .collect();
        return ResolvedChanged {
            state: ChangedState::Present,
            ranges: spec.changed_lines.clone(),
            files,
        };
    }
    let Some(base) = spec.base_revision.as_deref() else {
        return ResolvedChanged::not_supplied();
    };
    match diff_from_base(dir, base) {
        Ok((ranges, files)) => ResolvedChanged {
            state: ChangedState::Present,
            ranges,
            files,
        },
        Err(reason) => ResolvedChanged::unavailable(reason),
    }
}

fn diff_from_base(
    dir: &Path,
    base: &str,
) -> Result<(Vec<ChangedLineRange>, BTreeSet<String>), String> {
    if base.starts_with('-') || base.chars().any(char::is_control) {
        return Err("changed.base_revision is not a valid git ref".to_owned());
    }
    if !dir.join(".git").exists() {
        return Err(format!(
            "changed.base_revision {base} cannot be read: the materialised tree carries no git \
             history; supply changed_lines"
        ));
    }
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args([
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--unified=0",
            base,
            "--",
        ])
        .env_clear();
    for (key, value) in crate::runner::child_env::base_environment() {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|error| format!("git diff failed to start: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git diff {base} failed: {}", stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_git_diff(&stdout))
}

fn parse_git_diff(diff: &str) -> (Vec<ChangedLineRange>, BTreeSet<String>) {
    let mut ranges = Vec::new();
    let mut files = BTreeSet::new();
    let mut current_path: Option<String> = None;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = rest.trim();
            if path == "/dev/null" {
                current_path = None;
            } else {
                let normalized = path.strip_prefix("b/").unwrap_or(path);
                files.insert(normalized.to_owned());
                current_path = Some(normalized.to_owned());
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("@@ ") else {
            continue;
        };
        let Some(path) = current_path.as_ref() else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        if parts.next().is_none() {
            continue;
        }
        let Some(new_part) = parts.next().and_then(|part| part.strip_prefix('+')) else {
            continue;
        };
        let (start_text, count_text) = new_part.split_once(',').unwrap_or((new_part, "1"));
        let (Ok(start), Ok(count)) = (start_text.parse::<u32>(), count_text.parse::<u32>()) else {
            continue;
        };
        if count > 0 {
            let start_line = start.max(1);
            let end_line = start_line.saturating_add(count - 1);
            ranges.push(ChangedLineRange {
                path: path.clone(),
                start_line,
                end_line,
            });
        }
    }
    (ranges, files)
}

fn line_is_executable(lang: Option<TestLang>, line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("*/")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
        || trimmed.starts_with("<!--")
    {
        return false;
    }
    if matches!(trimmed, "{" | "}" | "};" | ");" | ")" | ",") {
        return false;
    }
    if matches!(lang, Some(TestLang::Java | TestLang::CSharp))
        && trimmed.starts_with('@')
        && !trimmed.ends_with(';')
    {
        return false;
    }
    if lang == Some(TestLang::CSharp) && trimmed.starts_with('[') && trimmed.ends_with(']') {
        return false;
    }
    true
}

#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one ordered evaluation over coverage, patch, delta and quality checks.
fn evaluate_patch_coverage(
    options: &TestsOptions,
    eval: &CoverageEval,
    resolved: &ResolvedChanged,
    files: &BTreeMap<String, String>,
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
    match &resolved.state {
        ChangedState::NotSupplied => {
            return TestsPatchCoverage::not_computed("changed_lines not supplied");
        }
        ChangedState::Unavailable(reason) => {
            return TestsPatchCoverage::indeterminate(format!(
                "changed set could not be derived: {reason}"
            ));
        }
        ChangedState::Present => {}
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
    let mut file_indices = Vec::with_capacity(resolved.ranges.len());
    for range in &resolved.ranges {
        let Some(index) = report
            .files
            .iter()
            .position(|file| paths_match(&file.path, &range.path))
        else {
            return TestsPatchCoverage::indeterminate(format!(
                "changed file `{}` is absent from the coverage report",
                range.path
            ));
        };
        file_indices.push(index);
    }
    let mut covered_lines: u64 = 0;
    let mut total_lines: u64 = 0;
    let mut examined: u64 = 0;
    let mut patch_findings: Vec<FamilyFinding> = Vec::new();
    let mut exceeded = false;
    'ranges: for (range, index) in resolved.ranges.iter().zip(file_indices) {
        let source = files
            .iter()
            .find(|(path, _)| paths_match(path, &range.path))
            .map(|(_, text)| text.as_str());
        let lang = source_lang(&range.path);
        let source_lines: Vec<&str> = source.map_or_else(Vec::new, |text| text.lines().collect());
        let map = report.files[index].line_hits.as_ref();
        let mut line = range.start_line;
        loop {
            if examined >= MAX_PATCH_LINES {
                exceeded = true;
                break 'ranges;
            }
            examined = examined.saturating_add(1);
            let executable = usize::try_from(line.saturating_sub(1))
                .ok()
                .and_then(|line_index| source_lines.get(line_index))
                .is_none_or(|text_line| line_is_executable(lang, text_line));
            if executable && let Some(map) = map {
                if map.is_missing(line) {
                    total_lines = total_lines.saturating_add(1);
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
                } else if map.is_covered(line) {
                    covered_lines = covered_lines.saturating_add(1);
                    total_lines = total_lines.saturating_add(1);
                }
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

struct TestUnit {
    name: String,
    start_line: u32,
    end_line: u32,
    body: String,
    line_count: u32,
    skipped: bool,
}

struct SkippedMarker {
    line: u32,
    snippet: String,
}

#[derive(Default)]
struct TestScan {
    units: Vec<TestUnit>,
    skipped: Vec<SkippedMarker>,
    skip_ranges: Vec<(u32, u32)>,
}

impl TestScan {
    fn marker(&mut self, line: u32, snippet: String) {
        if self.skipped.iter().all(|existing| existing.line != line) {
            self.skipped.push(SkippedMarker { line, snippet });
        }
    }

    fn skip_range(&mut self, start_line: u32, end_line: u32) {
        self.skip_ranges.push((start_line, end_line));
    }

    fn push_unit(
        &mut self,
        name: String,
        start_line: u32,
        end_line: u32,
        body: String,
        skipped: bool,
    ) {
        let line_count = end_line.saturating_sub(start_line).saturating_add(1);
        self.units.push(TestUnit {
            name,
            start_line,
            end_line,
            body,
            line_count,
            skipped,
        });
    }
}

fn row_line(row: usize) -> u32 {
    u32::try_from(row).unwrap_or(u32::MAX - 1).saturating_add(1)
}

fn node_start_line(node: Node<'_>) -> u32 {
    row_line(node.start_position().row)
}

fn node_end_line(node: Node<'_>) -> u32 {
    row_line(node.end_position().row)
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn field_text<'a>(node: Node<'_>, source: &'a str, field: &str) -> &'a str {
    node.child_by_field_name(field)
        .map_or("", |child| node_text(child, source))
}

fn named_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let count = u32::try_from(node.named_child_count()).unwrap_or(u32::MAX);
    (0..count).filter_map(move |index| node.named_child(index))
}

fn trimmed_line(lines: &[&str], line: u32) -> String {
    usize::try_from(line.saturating_sub(1))
        .ok()
        .and_then(|index| lines.get(index))
        .map_or_else(String::new, |text| (*text).trim().to_owned())
}

fn ts_language(lang: TestLang) -> Language {
    match lang {
        TestLang::Rust => Language::new(tree_sitter_rust::LANGUAGE),
        TestLang::Python => Language::new(tree_sitter_python::LANGUAGE),
        TestLang::JavaScript => Language::new(tree_sitter_javascript::LANGUAGE),
        TestLang::TypeScript => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        TestLang::Tsx => Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        TestLang::Go => Language::new(tree_sitter_go::LANGUAGE),
        TestLang::C => Language::new(tree_sitter_c::LANGUAGE),
        TestLang::Cpp => Language::new(tree_sitter_cpp::LANGUAGE),
        TestLang::Java => Language::new(tree_sitter_java::LANGUAGE),
        TestLang::CSharp => Language::new(tree_sitter_c_sharp::LANGUAGE),
    }
}

fn parse_test_tree(lang: TestLang, text: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    if parser.set_language(&ts_language(lang)).is_err() {
        return None;
    }
    parser.parse(text, None)
}

fn walk_python(
    node: Node<'_>,
    source: &str,
    lines: &[&str],
    scan: &mut TestScan,
    inside_function: bool,
) {
    match node.kind() {
        "decorator" => {
            let text = node_text(node, source).trim();
            if PY_SKIP_RE.is_match(text) {
                let line = node_start_line(node);
                scan.marker(line, trimmed_line(lines, line));
            }
        }
        "call" => {
            if PY_SKIP_CALL_RE.is_match(node_text(node, source)) {
                let line = node_start_line(node);
                scan.marker(line, trimmed_line(lines, line));
            }
        }
        "function_definition" | "async_function_definition" => {
            if !inside_function {
                let name = field_text(node, source, "name");
                if name.starts_with("test_") || name == "test" {
                    let mut skipped = false;
                    if let Some(parent) = node.parent()
                        && parent.kind() == "decorated_definition"
                    {
                        for child in named_children(parent) {
                            if child.kind() == "decorator"
                                && PY_SKIP_RE.is_match(node_text(child, source).trim())
                            {
                                skipped = true;
                            }
                        }
                    }
                    let body = field_text(node, source, "body");
                    scan.push_unit(
                        name.to_owned(),
                        node_start_line(node),
                        node_end_line(node),
                        body.to_owned(),
                        skipped,
                    );
                }
            }
            for child in named_children(node) {
                walk_python(child, source, lines, scan, true);
            }
            return;
        }
        _ => {}
    }
    for child in named_children(node) {
        walk_python(child, source, lines, scan, inside_function);
    }
}

fn rust_attribute_inner(text: &str) -> &str {
    let inner = text
        .strip_prefix("#![")
        .or_else(|| text.strip_prefix("#["))
        .unwrap_or(text);
    inner.strip_suffix(']').unwrap_or(inner).trim()
}

fn rust_attribute_is(inner: &str, name: &str) -> bool {
    let head = inner
        .split(['(', '=', ' ', '\t', '\n'])
        .next()
        .unwrap_or("")
        .trim();
    head == name
        || head
            .strip_suffix(name)
            .is_some_and(|prefix| prefix.ends_with("::"))
}

fn walk_rust(node: Node<'_>, source: &str, lines: &[&str], scan: &mut TestScan) {
    if node.kind() == "attribute_item" {
        let inner = rust_attribute_inner(node_text(node, source).trim());
        if rust_attribute_is(inner, "ignore") {
            let line = node_start_line(node);
            scan.marker(line, trimmed_line(lines, line));
        }
    }
    if node.kind() == "function_item" {
        let mut is_test = false;
        let mut skipped = false;
        let mut sibling = node.prev_named_sibling();
        while let Some(previous) = sibling {
            match previous.kind() {
                "attribute_item" => {
                    let inner = rust_attribute_inner(node_text(previous, source).trim());
                    if rust_attribute_is(inner, "test") || rust_attribute_is(inner, "rstest") {
                        is_test = true;
                    }
                    if rust_attribute_is(inner, "ignore") {
                        skipped = true;
                    }
                    sibling = previous.prev_named_sibling();
                }
                "line_comment" | "block_comment" => {
                    sibling = previous.prev_named_sibling();
                }
                _ => break,
            }
        }
        if is_test {
            let body = field_text(node, source, "body");
            scan.push_unit(
                field_text(node, source, "name").to_owned(),
                node_start_line(node),
                node_end_line(node),
                body.to_owned(),
                skipped,
            );
        }
    }
    for child in named_children(node) {
        walk_rust(child, source, lines, scan);
    }
}

fn walk_go(node: Node<'_>, source: &str, lines: &[&str], scan: &mut TestScan) {
    match node.kind() {
        "function_declaration" => {
            let name = field_text(node, source, "name");
            if name.starts_with("Test") {
                let body = field_text(node, source, "body");
                scan.push_unit(
                    name.to_owned(),
                    node_start_line(node),
                    node_end_line(node),
                    body.to_owned(),
                    false,
                );
            }
        }
        "call_expression" => {
            if let Some(function) = node.child_by_field_name("function")
                && function.kind() == "selector_expression"
            {
                let field = field_text(function, source, "field");
                if matches!(field, "Skip" | "Skipf" | "SkipNow") {
                    let line = node_start_line(node);
                    scan.marker(line, trimmed_line(lines, line));
                }
            }
        }
        _ => {}
    }
    for child in named_children(node) {
        walk_go(child, source, lines, scan);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsCallRole {
    Test,
    SkippedTest,
    SkippedSuite,
    Other,
}

fn js_callee(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("function")
        .map_or_else(String::new, |function| {
            node_text(function, source)
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect()
        })
}

fn js_call_role(callee: &str) -> JsCallRole {
    if matches!(callee, "xdescribe" | "xcontext" | "xsuite") {
        return JsCallRole::SkippedSuite;
    }
    if matches!(callee, "xit" | "xtest") {
        return JsCallRole::SkippedTest;
    }
    let parts: Vec<&str> = callee.split('.').collect();
    let base = parts.first().copied().unwrap_or("");
    let last = parts.last().copied().unwrap_or("");
    if parts.iter().any(|part| matches!(*part, "skip" | "todo")) {
        return if matches!(base, "describe" | "suite" | "context") {
            JsCallRole::SkippedSuite
        } else {
            JsCallRole::SkippedTest
        };
    }
    if matches!(base, "test" | "it")
        && matches!(
            last,
            "test" | "it" | "only" | "concurrent" | "sequential" | "fails" | "each"
        )
    {
        return JsCallRole::Test;
    }
    JsCallRole::Other
}

fn js_string_literal(text: &str) -> String {
    text.trim()
        .trim_matches(|ch| matches!(ch, '\'' | '"' | '`'))
        .to_owned()
}

fn js_in_skipped_suite(node: Node<'_>, source: &str) -> bool {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == "call_expression"
            && js_call_role(&js_callee(ancestor, source)) == JsCallRole::SkippedSuite
        {
            return true;
        }
        current = ancestor.parent();
    }
    false
}

fn walk_js(node: Node<'_>, source: &str, lines: &[&str], scan: &mut TestScan) {
    if node.kind() == "call_expression" {
        let callee = js_callee(node, source);
        match js_call_role(&callee) {
            JsCallRole::SkippedTest => {
                let line = node_start_line(node);
                scan.marker(line, trimmed_line(lines, line));
            }
            JsCallRole::SkippedSuite => {
                let start = node_start_line(node);
                scan.marker(start, trimmed_line(lines, start));
                scan.skip_range(start, node_end_line(node));
            }
            JsCallRole::Test => {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    let mut name = String::from("<anonymous>");
                    let mut callback: Option<Node<'_>> = None;
                    for argument in named_children(arguments) {
                        if matches!(argument.kind(), "string" | "template_string") {
                            if name == "<anonymous>" {
                                name = js_string_literal(node_text(argument, source));
                            }
                        } else if callback.is_none()
                            && matches!(
                                argument.kind(),
                                "arrow_function"
                                    | "function_expression"
                                    | "function"
                                    | "generator_function"
                            )
                        {
                            callback = Some(argument);
                        }
                    }
                    if let Some(callback) = callback {
                        let body = node_text(callback, source);
                        scan.push_unit(
                            name,
                            node_start_line(node),
                            node_end_line(callback),
                            body.to_owned(),
                            js_in_skipped_suite(node, source),
                        );
                    }
                }
            }
            JsCallRole::Other => {}
        }
    }
    for child in named_children(node) {
        walk_js(child, source, lines, scan);
    }
}

fn collect_java_annotations(node: Node<'_>, source: &str, out: &mut Vec<(String, u32)>) {
    match node.kind() {
        "annotation" | "marker_annotation" => {
            let name = field_text(node, source, "name");
            let last = name.rsplit('.').next().unwrap_or(name).trim().to_owned();
            out.push((last, node_start_line(node)));
        }
        _ => {
            for child in named_children(node) {
                collect_java_annotations(child, source, out);
            }
        }
    }
}

fn java_annotations(node: Node<'_>, source: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for child in named_children(node) {
        if child.kind() == "modifiers" || matches!(child.kind(), "annotation" | "marker_annotation")
        {
            collect_java_annotations(child, source, &mut out);
        }
    }
    out
}

fn java_is_test_annotation(name: &str) -> bool {
    matches!(
        name,
        "Test" | "ParameterizedTest" | "RepeatedTest" | "TestFactory" | "TestTemplate"
    )
}

fn walk_java(node: Node<'_>, source: &str, lines: &[&str], scan: &mut TestScan) {
    match node.kind() {
        "method_declaration" => {
            let annotations = java_annotations(node, source);
            let mut is_test = false;
            let mut skipped = false;
            for (name, line) in &annotations {
                if java_is_test_annotation(name) {
                    is_test = true;
                }
                if matches!(name.as_str(), "Disabled" | "Ignore") {
                    skipped = true;
                    scan.marker(*line, trimmed_line(lines, *line));
                }
            }
            if is_test && let Some(body) = node.child_by_field_name("body") {
                let start = node
                    .child_by_field_name("name")
                    .map_or_else(|| node_start_line(node), node_start_line);
                scan.push_unit(
                    field_text(node, source, "name").to_owned(),
                    start,
                    node_end_line(node),
                    node_text(body, source).to_owned(),
                    skipped,
                );
            }
        }
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration" => {
            for (name, line) in java_annotations(node, source) {
                if matches!(name.as_str(), "Disabled" | "Ignore") {
                    scan.marker(line, trimmed_line(lines, line));
                    scan.skip_range(node_start_line(node), node_end_line(node));
                }
            }
        }
        _ => {}
    }
    for child in named_children(node) {
        walk_java(child, source, lines, scan);
    }
}

fn contains_word(text: &str, word: &str) -> bool {
    let mut search = text;
    while let Some(index) = search.find(word) {
        let before = search[..index].chars().next_back();
        let after = search[index + word.len()..].chars().next();
        let boundary_before = before.is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'));
        let boundary_after = after.is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'));
        if boundary_before && boundary_after {
            return true;
        }
        search = &search[index + word.len()..];
    }
    false
}

fn walk_csharp(node: Node<'_>, source: &str, lines: &[&str], scan: &mut TestScan) {
    if node.kind() == "method_declaration" {
        let mut is_test = false;
        let mut skipped = false;
        for child in named_children(node) {
            if child.kind() != "attribute_list" {
                continue;
            }
            let text = node_text(child, source);
            if [
                "Fact",
                "Theory",
                "Test",
                "TestCase",
                "TestMethod",
                "DataTestMethod",
            ]
            .iter()
            .any(|name| contains_word(text, name))
            {
                is_test = true;
            }
            if contains_word(text, "Ignore") || contains_word(text, "Skip") {
                skipped = true;
                let line = node_start_line(child);
                scan.marker(line, trimmed_line(lines, line));
            }
        }
        if is_test && let Some(body) = node.child_by_field_name("body") {
            let start = node
                .child_by_field_name("name")
                .map_or_else(|| node_start_line(node), node_start_line);
            scan.push_unit(
                field_text(node, source, "name").to_owned(),
                start,
                node_end_line(node),
                node_text(body, source).to_owned(),
                skipped,
            );
        }
    }
    for child in named_children(node) {
        walk_csharp(child, source, lines, scan);
    }
}

fn c_test_name(macro_name: &str, args: &str) -> String {
    let trimmed = args.trim();
    if matches!(
        macro_name,
        "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P"
    ) && let Some((_, name)) = trimmed.split_once(',')
    {
        return name.trim().trim_matches('"').to_owned();
    }
    if let Some(start) = trimmed.find('"')
        && let Some(relative_end) = trimmed[start + 1..].find('"')
    {
        return trimmed[start + 1..start + 1 + relative_end].to_owned();
    }
    trimmed.trim_matches('"').to_owned()
}

fn c_block_bounds(lines: &[&str], start_idx: usize, after_col: usize) -> Option<(usize, usize)> {
    let mut depth: i32 = 0;
    let mut started = false;
    let mut first_line = start_idx;
    let mut in_block_comment = false;
    for (offset, raw) in lines[start_idx..].iter().enumerate() {
        let index = start_idx + offset;
        let bytes = raw.as_bytes();
        let begin = if offset == 0 { after_col } else { 0 };
        let mut position = begin;
        let mut quote: Option<u8> = None;
        while position < bytes.len() {
            let byte = bytes[position];
            if in_block_comment {
                if byte == b'*' && bytes.get(position + 1) == Some(&b'/') {
                    in_block_comment = false;
                    position += 2;
                    continue;
                }
                position += 1;
                continue;
            }
            if let Some(delimiter) = quote {
                if byte == b'\\' {
                    position += 2;
                    continue;
                }
                if byte == delimiter {
                    quote = None;
                }
                position += 1;
                continue;
            }
            if byte == b'/' && bytes.get(position + 1) == Some(&b'/') {
                break;
            }
            if byte == b'/' && bytes.get(position + 1) == Some(&b'*') {
                in_block_comment = true;
                position += 2;
                continue;
            }
            if byte == b'"' || byte == b'\'' {
                quote = Some(byte);
                position += 1;
                continue;
            }
            if byte == b'{' {
                if !started {
                    started = true;
                    first_line = index;
                }
                depth += 1;
            } else if byte == b'}' && started {
                depth -= 1;
                if depth == 0 {
                    return Some((first_line, index));
                }
            }
            position += 1;
        }
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: one structural scan of macro-based C/C++ test blocks.
fn scan_c_family(lines: &[&str], scan: &mut TestScan) {
    let mut index = 0usize;
    while index < lines.len() {
        let raw_line = lines[index];
        if let Some(captures) = C_TEST_MACRO_RE.captures(raw_line)
            && let Some(open) = raw_line.find('(')
            && let Some(close) = raw_line[open + 1..]
                .find(')')
                .map(|offset| open + 1 + offset)
        {
            let macro_name = captures.get(1).map_or("", |matched| matched.as_str());
            let args = &raw_line[open + 1..close];
            let name = c_test_name(macro_name, args);
            if let Some((body_start, body_end)) = c_block_bounds(lines, index, close) {
                let macro_line = row_line(index);
                let end_line = row_line(body_end);
                let disabled = name.starts_with("DISABLED_") || args.contains("[.]");
                let mut skipped = disabled;
                if disabled {
                    scan.marker(macro_line, trimmed_line(lines, macro_line));
                }
                for (offset, body_line) in lines
                    .iter()
                    .enumerate()
                    .take(body_end.saturating_add(1))
                    .skip(body_start)
                {
                    if body_line.contains("GTEST_SKIP(") || body_line.contains("SKIP(") {
                        let line = row_line(offset);
                        scan.marker(line, body_line.trim().to_owned());
                        skipped = true;
                    }
                }
                let body = if body_start == index {
                    let offset = raw_line.find('{').map_or(0, |position| position + 1);
                    let mut text = String::from(raw_line.get(offset..).unwrap_or(""));
                    for line in &lines[index + 1..=body_end] {
                        text.push('\n');
                        text.push_str(line);
                    }
                    text
                } else {
                    lines[body_start..=body_end].join("\n")
                };
                scan.push_unit(name, macro_line, end_line, body, skipped);
                index = body_end + 1;
                continue;
            }
        }
        index += 1;
    }
}

fn scan_test_quality(
    path: &str,
    lang: TestLang,
    text: &str,
    lines: &[&str],
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut TestsMetrics,
) {
    let mut scan = TestScan::default();
    if matches!(lang, TestLang::C | TestLang::Cpp) {
        scan_c_family(lines, &mut scan);
    } else if let Some(tree) = parse_test_tree(lang, text) {
        let root = tree.root_node();
        match lang {
            TestLang::Python => walk_python(root, text, lines, &mut scan, false),
            TestLang::Rust => walk_rust(root, text, lines, &mut scan),
            TestLang::Go => walk_go(root, text, lines, &mut scan),
            TestLang::JavaScript | TestLang::TypeScript | TestLang::Tsx => {
                walk_js(root, text, lines, &mut scan);
            }
            TestLang::Java => walk_java(root, text, lines, &mut scan),
            TestLang::CSharp => walk_csharp(root, text, lines, &mut scan),
            TestLang::C | TestLang::Cpp => {}
        }
    }
    for marker in &scan.skipped {
        metrics.skipped_tests = metrics.skipped_tests.saturating_add(1);
        findings.push(finding(
            "skipped_test",
            "warning",
            format!(
                "Test is skipped or ignored ({})",
                marker.snippet.chars().take(60).collect::<String>()
            ),
            path,
            marker.line,
            marker.line,
            Some(marker.snippet.clone()),
            "Enable the test or delete it with a reason instead of skipping.".to_owned(),
        ));
    }
    for unit in &scan.units {
        let skipped = unit.skipped
            || scan
                .skipped
                .iter()
                .any(|marker| marker.line >= unit.start_line && marker.line <= unit.end_line)
            || scan
                .skip_ranges
                .iter()
                .any(|(start, end)| unit.start_line >= *start && unit.start_line <= *end);
        if skipped {
            continue;
        }
        if ASSERTION_TOKENS
            .iter()
            .any(|token| unit.body.contains(token))
        {
            continue;
        }
        metrics.assertion_free_tests = metrics.assertion_free_tests.saturating_add(1);
        findings.push(finding(
            "assertion_free",
            "warning",
            format!("Test function `{}` makes no assertion", unit.name),
            path,
            unit.start_line,
            unit.end_line,
            Some(format!("{}: {} lines", unit.name, unit.line_count)),
            format!("Add an assertion to `{}` so the test can fail.", unit.name),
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
        scan_test_quality(path, lang, text, &lines, &mut findings, &mut metrics);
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
    let resolved_changed = resolve_changed(dir, changed);
    let patch_coverage =
        evaluate_patch_coverage(options, &eval, &resolved_changed, &files, &mut findings);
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
            let path_hint = name
                .split_once("::")
                .map(|(path, _)| path)
                .filter(|path| !path.is_empty());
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
                located.unwrap_or_else(|| (path_hint.map_or_else(String::new, str::to_owned), 0));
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
    let untested_check = match &resolved_changed.state {
        ChangedState::NotSupplied => FamilyCheck {
            name: "untested_change".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("changed_lines not supplied".to_owned()),
        },
        ChangedState::Unavailable(reason) => FamilyCheck {
            name: "untested_change".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some(reason.clone()),
        },
        ChangedState::Present => {
            let mut changed_sources: BTreeMap<String, u32> = BTreeMap::new();
            for range in &resolved_changed.ranges {
                if is_test_path(&range.path) || !files.contains_key(&range.path) {
                    continue;
                }
                changed_sources
                    .entry(range.path.clone())
                    .or_insert(range.start_line);
            }
            for path in &resolved_changed.files {
                if is_test_path(path) || !files.contains_key(path) {
                    continue;
                }
                changed_sources.entry(path.clone()).or_insert(1);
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
