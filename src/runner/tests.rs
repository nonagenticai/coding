//! Deterministic `tests` analysis family (`coding.tests/1`).
//!
//! Evaluates a tri-state coverage threshold gate (lines/functions/branches, advisory by default),
//! patch coverage on the shared `changed.changed_lines` ranges over the bounded per-file
//! line-hit maps the coverage parsers retain, a read-time coverage delta against a base report,
//! and test-quality rules: tests that are skipped or cannot fail (see [`super::test_quality`]),
//! changed source files with no mapped test and caller-supplied flaky test names. Missing inputs are
//! `indeterminate`/`not_computed` with a reason — the runner Pod has no service database.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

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
use crate::runner::test_quality::{self, TestLang, clamp_evidence, is_test_path, source_lang};
use crate::workspace::Tree;

/// Maximum eligible files the tests family reads from one tree.
pub const MAX_TESTS_FILES: usize = 5_000;
/// Maximum findings returned in one tests report.
pub const MAX_TESTS_FINDINGS: usize = 100;
/// Maximum changed lines inspected for patch coverage before reporting `indeterminate`.
const MAX_PATCH_LINES: u64 = 20_000;
/// Maximum source bytes the family reads from one tree.
const MAX_TESTS_BYTES: u64 = 32 * 1024 * 1024;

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
    let output = Command::new("git")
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

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    }
}

/// Says how much of the tree's source was not read and why.
fn incomplete_reason(partition: &FamilyCoveragePartition, walk_truncated: bool) -> String {
    let skipped = &partition.files_skipped;
    let source = partition
        .files_eligible
        .saturating_sub(skipped.unsupported_language);
    let mut reason = format!(
        "coverage incomplete: {} of {source} source files were read; not read: {} over the limit \
         of {MAX_TESTS_FILES} files or {} MiB, {} larger than {} KiB, {} unreadable",
        partition.files_analyzed,
        skipped.cap,
        MAX_TESTS_BYTES / (1024 * 1024),
        skipped.too_large,
        MAX_ANALYZE_FILE_BYTES / 1024,
        skipped.unreadable,
    );
    if walk_truncated {
        let _ = write!(
            reason,
            "; the tree has more than {MAX_ANALYSIS_WALK_FILES} files and was not listed completely"
        );
    }
    reason
}

/// Says which tests have no verdict because a function they call was not read.
fn undecided_reason(undecided: &[FamilyFinding]) -> Option<String> {
    let first = undecided.first()?;
    Some(format!(
        "{} tests without an assertion of their own may assert in a file that was not read; the \
         first is {}:{}",
        undecided.len(),
        first.path,
        first.start_line
    ))
}

/// Says which languages in this tree the own-source rule does not cover, so that a missing
/// finding does not read as a clean result.
fn own_source_gap(languages: &BTreeSet<&'static str>) -> Option<String> {
    let names: Vec<&str> = languages.iter().copied().collect();
    (!names.is_empty()).then(|| format!("not checked for {} tests", names.join(", ")))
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
    let mut selected: Vec<String> = Vec::new();
    let mut unread: Vec<String> = Vec::new();
    for relative in paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        let is_source = source_lang(&relative).is_some();
        if !filter.in_scope(&relative) {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
            if is_source {
                unread.push(relative);
            }
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        if is_source {
            selected.push(relative);
        } else {
            partition.files_skipped.unsupported_language = partition
                .files_skipped
                .unsupported_language
                .saturating_add(1);
        }
    }
    // Tests and their support files come first, so a limit cuts other source files before them.
    selected.sort_by_cached_key(|path| (test_quality::read_rank(path), path.clone()));
    let mut bytes_read: u64 = 0;
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    for relative in selected {
        let path = dir.join(&relative);
        let skipped = &mut partition.files_skipped;
        let size = std::fs::metadata(&path).map(|metadata| metadata.len());
        let text = match size {
            Err(_) => Err(&mut skipped.unreadable),
            Ok(size) if size > file_byte_cap => Err(&mut skipped.too_large),
            Ok(size)
                if files.len() >= MAX_TESTS_FILES
                    || bytes_read.saturating_add(size) > MAX_TESTS_BYTES =>
            {
                Err(&mut skipped.cap)
            }
            Ok(size) => match std::fs::read_to_string(&path) {
                Ok(text) => {
                    bytes_read = bytes_read.saturating_add(size);
                    Ok(text)
                }
                Err(_) => Err(&mut skipped.unreadable),
            },
        };
        match text {
            Ok(text) => {
                partition.files_analyzed = partition.files_analyzed.saturating_add(1);
                files.insert(relative, text);
            }
            Err(count) => {
                *count = count.saturating_add(1);
                unread.push(relative);
            }
        }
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
        Some(incomplete_reason(&partition, walk_truncated))
    };

    // Test-quality scanning over the tree.
    let quality = test_quality::check(
        files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str())),
        &unread.iter().map(String::as_str).collect::<Vec<_>>(),
        !walk_truncated,
    );
    let undecided = undecided_reason(&quality.undecided);
    let mut findings: Vec<FamilyFinding> = quality.findings;
    let mut metrics = TestsMetrics {
        files_analyzed: partition.files_analyzed,
        ..quality.metrics
    };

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
                status: scan_status,
                reason: scan_reason.clone(),
            }
        }
    };

    // The most serious findings come first, so the inline bound cuts the least serious ones.
    findings.sort_by(|left, right| {
        (
            severity_rank(&left.severity),
            left.path.as_str(),
            left.start_line,
            left.end_line,
            left.rule.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                severity_rank(&right.severity),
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
    let mut checks = vec![gate_check, patch_check, delta_check];
    checks.extend(
        [
            "skipped_tests",
            "empty_test",
            "tautological_assertion",
            "unawaited_assertion",
            "silent_return",
        ]
        .map(|name| FamilyCheck {
            name: name.to_owned(),
            status: scan_status,
            reason: scan_reason.clone(),
        }),
    );
    checks.push(FamilyCheck {
        name: "assertion_free".to_owned(),
        status: if undecided.is_some() {
            FamilyCheckStatus::Unverified
        } else {
            scan_status
        },
        reason: match (&scan_reason, undecided) {
            (Some(scan), Some(undecided)) => Some(format!("{scan}; {undecided}")),
            (scan, undecided) => undecided.or_else(|| scan.clone()),
        },
    });
    checks.push(FamilyCheck {
        name: "self_referential_source".to_owned(),
        status: scan_status,
        reason: scan_reason.or_else(|| own_source_gap(&quality.own_source_unchecked)),
    });
    checks.extend([flaky_check, untested_check]);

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
