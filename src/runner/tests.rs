//! Deterministic `tests` analysis family (`coding.tests/1`).
//!
//! Evaluates a tri-state coverage threshold gate (lines/functions/branches, advisory by default),
//! patch coverage on the shared `changed.changed_lines` ranges over the bounded per-file
//! line-hit maps the coverage parsers retain, a read-time coverage delta against a base report,
//! and test-quality rules: tests that are skipped or cannot fail (see [`super::test_quality`]),
//! BDD scenarios whose steps check nothing (see [`super::test_quality::bdd`]),
//! changed source files with no mapped test and caller-supplied flaky test names. Missing inputs are
//! `indeterminate`/`not_computed` with a reason — the runner Pod has no service database.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::domain::{
    AnalyzeScope, ChangedLineRange, ChangedSpec, CoverageFormat, CoverageInput, TestsOptions,
};
use crate::intelligence::{EdgeKind, NodeKind, graph};
use crate::runner::analysis::{
    MAX_ANALYSIS_WALK_FILES, ScopeFilter, collect_build_files, collect_source_files,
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
use crate::runner::test_quality::{
    self, ReadGroup, TestLang, bdd, clamp_evidence, is_test_path, source_lang,
};
use crate::workspace::Tree;

/// Maximum eligible files the tests family reads from one tree.
pub const MAX_TESTS_FILES: usize = 20_000;
/// Maximum findings returned in one tests report.
pub const MAX_TESTS_FINDINGS: usize = 100;
/// Maximum changed lines inspected for patch coverage before reporting `indeterminate`.
const MAX_PATCH_LINES: u64 = 20_000;
/// Maximum source bytes the family reads from one tree.
const MAX_TESTS_BYTES: u64 = 128 * 1024 * 1024;
/// The largest source file the tests family reads.
pub const MAX_TESTS_FILE_BYTES: u64 = 1024 * 1024;

/// How much of a tree is read.
struct Limits {
    files: usize,
    bytes: u64,
    file_bytes: u64,
}

const LIMITS: Limits = Limits {
    files: MAX_TESTS_FILES,
    bytes: MAX_TESTS_BYTES,
    file_bytes: MAX_TESTS_FILE_BYTES,
};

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
        verify_ids: Vec::new(),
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
    let mut command = crate::runner::child_env::std_command(
        "git",
        crate::runner::child_env::Profile::RunnerInternal,
    );
    command.arg("-C").arg(dir).args([
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--unified=0",
        base,
        "--",
    ]);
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

/// What was read of the tree's source.
struct SourceTree {
    partition: FamilyCoveragePartition,
    /// Every source file read, with its text when that is needed after the scan.
    files: BTreeMap<String, String>,
    quality: test_quality::Quality,
    scenarios: bdd::Report,
    /// How many files in scope were not read, by group.
    unread: BTreeMap<ReadGroup, u64>,
}

/// Read and scan the source in `paths`, files with tests first, until a limit is reached.
fn read_tree(
    dir: &Path,
    paths: Vec<String>,
    filter: &ScopeFilter,
    limits: &Limits,
    listed: bool,
    keep_text: bool,
) -> SourceTree {
    let mut partition = FamilyCoveragePartition::default();
    let mut selected: Vec<(ReadGroup, String)> = Vec::new();
    let mut outside: Vec<String> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    let size_of = |path: &str| std::fs::metadata(dir.join(path)).map(|metadata| metadata.len());
    for path in paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        if !filter.in_scope(&path) {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
            outside.push(path);
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        let text = || {
            size_of(&path)
                .ok()
                .filter(|size| *size <= limits.file_bytes)
                .and_then(|_| std::fs::read_to_string(dir.join(&path)).ok())
                .unwrap_or_default()
        };
        if let Some(group) = test_quality::read_group(&path, text) {
            selected.push((group, path));
        } else {
            let count = &mut partition.files_skipped.unsupported_language;
            *count = count.saturating_add(1);
            unsupported.push(path);
        }
    }
    selected.sort_by_cached_key(|(group, path)| (*group, !bdd::is_feature(path), path.clone()));

    let mut files = BTreeMap::new();
    let mut unread: BTreeMap<ReadGroup, u64> = BTreeMap::new();
    let mut unread_paths: Vec<&str> = outside
        .iter()
        .map(String::as_str)
        .filter(|path| source_lang(path).is_some())
        .collect();
    let mut scanner = test_quality::Scanner::default();
    let mut scenarios = bdd::Collector::new(selected.iter().any(|(_, path)| bdd::is_feature(path)));
    let mut bytes_read: u64 = 0;
    for (group, path) in &selected {
        let skipped = &mut partition.files_skipped;
        let read = match size_of(path) {
            Err(_) => Err(&mut skipped.unreadable),
            Ok(size) if size > limits.file_bytes => Err(&mut skipped.too_large),
            Ok(size)
                if files.len() >= limits.files
                    || bytes_read.saturating_add(size) > limits.bytes =>
            {
                Err(&mut skipped.cap)
            }
            Ok(size) => match std::fs::read_to_string(dir.join(path)) {
                Ok(text) => Ok((size, text)),
                Err(_) => Err(&mut skipped.unreadable),
            },
        };
        match read {
            Ok((size, text)) => {
                bytes_read = bytes_read.saturating_add(size);
                partition.files_analyzed = partition.files_analyzed.saturating_add(1);
                scenarios.add(path, &text);
                if bdd::is_feature(path) {
                    continue;
                }
                scanner.add(path, &text);
                files.insert(path.clone(), if keep_text { text } else { String::new() });
            }
            Err(count) => {
                *count = count.saturating_add(1);
                *unread.entry(*group).or_default() += 1;
                scenarios.add_left_out(dir, path);
                if !bdd::is_feature(path) {
                    unread_paths.push(path);
                }
            }
        }
    }
    let quality = scanner.finish(&unread_paths, listed);
    for path in &unsupported {
        scenarios.add_left_out(dir, path);
    }
    SourceTree {
        partition,
        files,
        scenarios: judge_scenarios(dir, scenarios, outside, filter, listed, &quality),
        quality,
        unread,
    }
}

/// Judge the feature files, also with the step definitions in build directories, which the other
/// rules do not read. `outside` lists the files outside the scope.
fn judge_scenarios(
    dir: &Path,
    mut scenarios: bdd::Collector,
    mut outside: Vec<String>,
    filter: &ScopeFilter,
    mut listed: bool,
    quality: &test_quality::Quality,
) -> bdd::Report {
    if scenarios.is_active() {
        let (paths, truncated) = collect_build_files(dir, MAX_ANALYSIS_WALK_FILES);
        listed &= !truncated;
        for path in paths.into_iter().filter(|path| !bdd::is_feature(path)) {
            if filter.in_scope(&path) {
                scenarios.add_left_out(dir, &path);
            } else {
                outside.push(path);
            }
        }
    }
    let outside: Vec<&str> = outside.iter().map(String::as_str).collect();
    scenarios.finish(dir, &outside, listed, &quality.scenario_functions)
}

fn status_of(complete: bool) -> FamilyCheckStatus {
    if complete {
        FamilyCheckStatus::Computed
    } else {
        FamilyCheckStatus::Unverified
    }
}

/// Says how much of the tree's source was not read and why.
fn incomplete_reason(
    partition: &FamilyCoveragePartition,
    unread: &BTreeMap<ReadGroup, u64>,
    limits: &Limits,
    walk_truncated: bool,
) -> String {
    let skipped = &partition.files_skipped;
    let source = partition
        .files_eligible
        .saturating_sub(skipped.unsupported_language);
    let groups: Vec<String> = ReadGroup::ALL
        .iter()
        .map(|group| {
            let count = unread.get(group).copied().unwrap_or(0);
            format!("{count} {}", group.label())
        })
        .collect();
    let mut reason = format!(
        "coverage incomplete: {} of {source} source files were read; not read: {} ({} over the \
         limit of {} files or {} KiB, {} larger than {} KiB, {} unreadable)",
        partition.files_analyzed,
        groups.join(", "),
        skipped.cap,
        limits.files,
        limits.bytes / 1024,
        skipped.too_large,
        limits.file_bytes / 1024,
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
pub(crate) fn analyze(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &TestsOptions,
    changed: Option<&ChangedSpec>,
) -> Result<(TestsReport, Option<ReportArtifact>), String> {
    analyze_within(dir, scope, options, changed, &LIMITS)
}

#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one linear scan, coverage evaluation and report assembly.
fn analyze_within(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &TestsOptions,
    changed: Option<&ChangedSpec>,
    limits: &Limits,
) -> Result<(TestsReport, Option<ReportArtifact>), String> {
    let filter = ScopeFilter::from_scope(scope)?;
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    // Only these two need the source again after the scan.
    let keep_text = changed.is_some() || !options.flaky_tests.is_empty();
    let SourceTree {
        partition,
        files,
        quality,
        scenarios,
        unread,
    } = read_tree(dir, paths, &filter, limits, !walk_truncated, keep_text);
    debug_assert!(
        partition.partition_valid(),
        "tests coverage partition invariant violated: {partition:?}"
    );
    let scan_complete = unread.is_empty() && !walk_truncated;
    let scan_status = status_of(scan_complete);
    let scan_reason =
        (!scan_complete).then(|| incomplete_reason(&partition, &unread, limits, walk_truncated));
    // Other source holds no tests, so these rules saw every test without it.
    let rules_status = status_of(!walk_truncated && unread.keys().all(|g| *g == ReadGroup::Other));
    let undecided = undecided_reason(&quality.undecided);
    let mut findings: Vec<FamilyFinding> = quality.findings;
    let mut metrics = TestsMetrics {
        files_analyzed: partition.files_analyzed,
        ..quality.metrics
    };
    scenarios.add_to(&mut metrics);
    findings.extend(scenarios.findings);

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
            status: rules_status,
            reason: scan_reason.clone(),
        }),
    );
    // These two rules read feature files as well.
    if let Some(unread) = &scenarios.unread_features {
        for check in &mut checks {
            if matches!(check.name.as_str(), "skipped_tests" | "empty_test") {
                check.status = FamilyCheckStatus::Unverified;
                check.reason = Some(match check.reason.take() {
                    Some(reason) => format!("{reason}; {unread}"),
                    None => unread.clone(),
                });
            }
        }
    }
    checks.push(FamilyCheck {
        name: "assertion_free".to_owned(),
        status: if undecided.is_some() {
            FamilyCheckStatus::Unverified
        } else {
            rules_status
        },
        reason: match (&scan_reason, undecided) {
            (Some(scan), Some(undecided)) => Some(format!("{scan}; {undecided}")),
            (scan, undecided) => undecided.or_else(|| scan.clone()),
        },
    });
    checks.push(FamilyCheck {
        name: "self_referential_source".to_owned(),
        status: rules_status,
        reason: scan_reason.or_else(|| own_source_gap(&quality.own_source_unchecked)),
    });
    checks.extend(scenarios.checks);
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

#[cfg(test)]
mod limit_tests {
    use super::*;

    const EMPTY_TEST: &str = "#[test]\nfn empty() {}\n";
    const TREE: &[(&str, &str)] = &[
        (
            "a/util.rs",
            "pub fn equals(left: u32) {\n    assert_eq!(left, 3);\n}\n",
        ),
        ("b/helpers/page.ts", "export const open = () => 1;\n"),
        (
            "c/inline.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn empty() {}\n}\n",
        ),
        (
            "d/tests/called.rs",
            "use a::util::equals;\n\n#[test]\nfn called() {\n    equals(2 + 1);\n}\n",
        ),
        ("e/tests/late.rs", EMPTY_TEST),
    ];

    fn run(name: &str, files: usize) -> TestsReport {
        run_tree(name, TREE, files, &AnalyzeScope::default())
    }

    fn run_tree(
        name: &str,
        tree: &[(&str, &str)],
        files: usize,
        scope: &AnalyzeScope,
    ) -> TestsReport {
        let dir = std::env::temp_dir().join(format!("coding-tests-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, text) in tree {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
            std::fs::write(path, text).expect("file");
        }
        let limits = Limits { files, ..LIMITS };
        let report = analyze_within(&dir, scope, &TestsOptions::default(), None, &limits);
        let _ = std::fs::remove_dir_all(&dir);
        report.expect("report").0
    }

    fn check<'a>(report: &'a TestsReport, name: &str) -> (FamilyCheckStatus, &'a str) {
        let check = report.checks.iter().find(|check| check.name == name);
        let check = check.expect("the report lists the check");
        (check.status, check.reason.as_deref().unwrap_or(""))
    }

    fn found(report: &TestsReport) -> Vec<(&str, &str)> {
        let findings = report.findings.iter();
        findings
            .map(|finding| (finding.path.as_str(), finding.rule.as_str()))
            .collect()
    }

    /// @verify=VB-07
    #[test]
    fn scenarios_are_judged_with_the_files_a_limit_leaves_out() {
        let tree = [
            (
                "proof/cart.feature",
                "Feature: cart\n  @verify=CART-1\n  Scenario: proved\n    Then it is right\n\n  \
                 @verify=CART-2\n  Scenario: not proved\n    Then it is right\n",
            ),
            (
                "walk/start.feature",
                "Feature: walk\n  Scenario: acts\n    Then I open \"/\"\n",
            ),
            (
                ".coding-bdd.json",
                r#"{"act": ["I open {string}"], "check": ["I see {string}"]}"#,
            ),
            ("src/a.rs", EMPTY_TEST),
            (
                "src/total.rs",
                "/// @verify=CART-1\n#[test]\nfn total() {\n    assert_eq!(sum(), 1);\n}\n",
            ),
        ];
        let all = AnalyzeScope::default();
        let report = run_tree("scenarios", &tree, 1, &all);
        assert!(!report.coverage.complete);
        let expected = [
            ("proof/cart.feature", "unverified_scenario"),
            ("src/a.rs", "empty_test"),
            ("walk/start.feature", "scenario_without_check"),
            ("walk/start.feature", "step_without_check"),
        ];
        let sorted = |report: &TestsReport| {
            let mut found: Vec<(String, String)> = found(report)
                .into_iter()
                .map(|(path, rule)| (path.to_owned(), rule.to_owned()))
                .collect();
            found.sort();
            found
        };
        let owned = expected.map(|(path, rule)| (path.to_owned(), rule.to_owned()));
        assert_eq!(sorted(&report), owned);
        // None of the steps of the other feature is known.
        let (status, reason) = check(&report, "step_without_check");
        assert_eq!(status, FamilyCheckStatus::Unverified);
        assert!(
            reason.ends_with("1; the first is proof/cart.feature"),
            "{reason}"
        );

        // Step definitions and their helpers are found behind the limit as well.
        let mut steps = tree.to_vec();
        steps[2] = (
            "src/world.rs",
            "#[then(expr = \"I open {string}\")]\nfn open(world: &mut World) {\n    \
             world.go();\n}\n",
        );
        let report = run_tree("scenario-steps", &steps, 1, &all);
        let found = sorted(&report);
        assert!(
            found.contains(&("src/world.rs".to_owned(), "step_without_check".to_owned())),
            "{found:?}"
        );

        // A file outside the scope that defines steps may define the same one with a check.
        steps[4].1 = "/// @verify=CART-1\n#[then(expr = \"it is right\")]\nfn total() {\n    \
                      assert_eq!(sum(), 1);\n}\n";
        let scope = AnalyzeScope {
            exclude: vec!["src/total.rs".to_owned()],
            ..AnalyzeScope::default()
        };
        let report = run_tree("scenario-scope", &steps, 9, &scope);
        assert_eq!(sorted(&report), [owned[1].clone()]);
        for rule in ["step_without_check", "unbound_step", "unverified_scenario"] {
            let (status, reason) = check(&report, rule);
            assert_eq!(status, FamilyCheckStatus::NotComputed, "{rule}");
            assert!(reason.contains("scope"), "{rule}: {reason}");
            assert!(reason.contains("src/total.rs"), "{rule}: {reason}");
        }
    }

    /// @verify=VB-07
    #[test]
    fn rules_that_read_features_say_which_were_not_read() {
        let tree = [
            ("a/one.feature", "Feature: one\n  Scenario: empty\n"),
            (
                "a/zwei.feature",
                "# language: de\nFunktionalit\u{e4}t: zwei\n  Szenario: leer\n",
            ),
            ("src/a.rs", EMPTY_TEST),
        ];
        let all = AnalyzeScope::default();
        let report = run_tree("languages", &tree, 9, &all);
        assert_eq!(
            found(&report),
            [("a/one.feature", "empty_test"), ("src/a.rs", "empty_test")]
        );
        for rule in ["empty_test", "skipped_tests"] {
            let (status, reason) = check(&report, rule);
            assert_eq!(status, FamilyCheckStatus::Unverified, "{rule}");
            assert!(reason.contains("English or Dutch: 1"), "{rule}: {reason}");
        }
        assert_eq!(
            check(&report, "silent_return"),
            (FamilyCheckStatus::Computed, "")
        );
        let report = run_tree("one-language", &tree[..1], 9, &all);
        assert_eq!(
            check(&report, "empty_test"),
            (FamilyCheckStatus::Computed, "")
        );
    }

    /// @verify=VT-11
    #[test]
    fn a_cut_keeps_the_tests_and_names_what_was_left_out() {
        let empty = [
            ("c/inline.rs", "empty_test"),
            ("e/tests/late.rs", "empty_test"),
        ];

        let whole = run("whole", 5);
        assert!(whole.coverage.complete);
        assert_eq!(found(&whole), empty);
        assert_eq!(
            check(&whole, "assertion_free"),
            (FamilyCheckStatus::Computed, "")
        );

        // Only other source is left out: every test was seen, but one calls into that source.
        let other = run("other", 4);
        assert!(!other.coverage.complete);
        assert_eq!(found(&other), empty);
        let (status, reason) = check(&other, "empty_test");
        assert_eq!(status, FamilyCheckStatus::Computed);
        assert!(
            reason.contains("0 files with tests, 0 test support files, 1 other source files"),
            "{reason}"
        );
        let (status, reason) = check(&other, "assertion_free");
        assert_eq!(status, FamilyCheckStatus::Unverified);
        assert!(
            reason.contains("the first is d/tests/called.rs:4"),
            "{reason}"
        );

        let support = run("support", 3);
        assert_eq!(found(&support), empty);
        let (status, reason) = check(&support, "empty_test");
        assert_eq!(status, FamilyCheckStatus::Unverified);
        assert!(reason.contains("1 test support files"), "{reason}");

        let tests = run("tests", 2);
        assert_eq!(found(&tests), empty[..1]);
        let (status, reason) = check(&tests, "empty_test");
        assert_eq!(status, FamilyCheckStatus::Unverified);
        assert!(reason.contains("1 files with tests"), "{reason}");
    }
}
