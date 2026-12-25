//! Normalized test coverage: per-profile report paths and pure parsers.
//!
//! A `test` job that sets `input.options.coverage` runs its profile's coverage-aware test step
//! and writes a machine report under the source tree. This module reads those reports back and
//! normalizes them into one [`CoverageReport`] in `result.coverage`:
//!
//! * Python — `pytest --cov --cov-report=json:…` (coverage.py JSON)
//! * Rust — `cargo llvm-cov nextest --lcov` (lcov, or llvm-cov JSON export)
//! * Go — `go test -coverprofile=…` (Go cover profile)
//! * JS — `bun test --coverage --coverage-reporter=lcov` (lcov, or Istanbul JSON)
//! * C — `gcovr --xml` (Cobertura XML)
//! * Java — `JaCoCo` XML from Maven (`target/site/jacoco/jacoco.xml`) or Gradle
//!   (`build/reports/jacoco/test/jacocoTestReport.xml`, enabled by the runner-owned
//!   `.coding-jacoco.init.gradle` init script because the plugin defaults to HTML only)
//! * C# — coverlet `XPlat Code Coverage` Cobertura XML under `.coding-coverage/`
//!
//! Every parser is a pure function over report text so unit tests feed fixtures. A request that
//! asked for coverage but could not get a report is ALWAYS an explicit `computed: false` with a
//! reason — never a silently absent `result.coverage` and never an empty-looking pass.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::domain::Profile;
use crate::runner::{CBuild, JsManager};

/// The largest coverage report read into memory.
pub const MAX_COVERAGE_REPORT_BYTES: u64 = 32 * 1024 * 1024;
/// Largest JSON coverage report text handed to a parser; rejected before deserialization so a
/// caller cannot make `serde_json` allocate or scan without bound.
pub const MAX_COVERAGE_JSON_BYTES: usize = 32 * 1024 * 1024;
/// The most files one normalized report lists; the rest are counted in `files_clipped`.
pub const MAX_COVERAGE_FILES: usize = 500;
/// The most covered plus missing line numbers one file's bounded line-hit map retains.
pub const MAX_LINE_HITS_PER_FILE: usize = 10_000;

#[allow(clippy::trivially_copy_pass_by_ref)] // reason: serde `skip_serializing_if` predicate signature.
fn is_false(value: &bool) -> bool {
    !*value
}

/// How a coverage format yields per-line hit data for patch coverage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LineHitCapability {
    /// The format carries per-line hit data directly.
    Available,
    /// Line hits are derived from ranges or segments.
    Derived,
    /// The format carries no per-line data (totals/summary only).
    #[default]
    Unavailable,
}

impl LineHitCapability {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Derived => "derived",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A bounded per-file line-hit map: covered and missing executable lines, sorted and capped at
/// [`MAX_LINE_HITS_PER_FILE`]. `truncated` is true when the cap clipped the map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LineHitMap {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covered: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

impl LineHitMap {
    /// Whether the map has no line entries at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.covered.is_empty() && self.missing.is_empty()
    }

    /// Whether `line` was executed at least once.
    #[must_use]
    pub fn is_covered(&self, line: u32) -> bool {
        self.covered.binary_search(&line).is_ok()
    }

    /// Whether `line` is an executable line the report marked as missed.
    #[must_use]
    pub fn is_missing(&self, line: u32) -> bool {
        self.missing.binary_search(&line).is_ok()
    }

    /// Merge two maps, keeping the per-file cap and the truncation flag.
    fn merge(&mut self, other: &Self) {
        let covered_set: BTreeSet<u32> = self
            .covered
            .iter()
            .copied()
            .chain(other.covered.iter().copied())
            .collect();
        let missing_set: BTreeSet<u32> = self
            .missing
            .iter()
            .copied()
            .chain(other.missing.iter().copied())
            .filter(|line| !covered_set.contains(line))
            .collect();
        let mut truncated = self.truncated || other.truncated;
        let mut covered_lines = Vec::new();
        let mut missing_lines = Vec::new();
        for line in covered_set {
            if covered_lines.len() + missing_lines.len() >= MAX_LINE_HITS_PER_FILE {
                truncated = true;
                break;
            }
            covered_lines.push(line);
        }
        for line in missing_set {
            if covered_lines.len() + missing_lines.len() >= MAX_LINE_HITS_PER_FILE {
                truncated = true;
                break;
            }
            missing_lines.push(line);
        }
        self.covered = covered_lines;
        self.missing = missing_lines;
        self.truncated = truncated;
    }
}

#[derive(Default)]
struct LineHitBuilder {
    covered: BTreeSet<u32>,
    missing: BTreeSet<u32>,
    truncated: bool,
}

impl LineHitBuilder {
    fn record(&mut self, line: u32, hit: bool) {
        if hit {
            self.missing.remove(&line);
            if self.covered.contains(&line) {
                return;
            }
        } else if self.covered.contains(&line) || self.missing.contains(&line) {
            return;
        }
        if self.covered.len() + self.missing.len() >= MAX_LINE_HITS_PER_FILE {
            self.truncated = true;
            return;
        }
        if hit {
            self.covered.insert(line);
        } else {
            self.missing.insert(line);
        }
    }

    fn is_used(&self) -> bool {
        !self.covered.is_empty() || !self.missing.is_empty() || self.truncated
    }

    fn to_map(&self) -> LineHitMap {
        LineHitMap {
            covered: self.covered.iter().copied().collect(),
            missing: self.missing.iter().copied().collect(),
            truncated: self.truncated,
        }
    }
}

fn merge_line_hits(left: Option<LineHitMap>, right: Option<LineHitMap>) -> Option<LineHitMap> {
    match (left, right) {
        (Some(mut map), Some(other)) => {
            map.merge(&other);
            Some(map)
        }
        (Some(map), None) | (None, Some(map)) => Some(map),
        (None, None) => None,
    }
}

/// Reject coverage JSON text over [`MAX_COVERAGE_JSON_BYTES`] before any parser reads it.
fn oversized_coverage_json(label: &str, text: &str) -> Option<CoverageReport> {
    if text.len() > MAX_COVERAGE_JSON_BYTES {
        return Some(CoverageReport::uncomputed(format!(
            "{label} is {} bytes, over the {MAX_COVERAGE_JSON_BYTES}-byte cap",
            text.len()
        )));
    }
    None
}

/// Report file written relative to a source's plan directory for each profile.
pub const PYTEST_JSON_REPORT: &str = ".coding-coverage-pytest.json";
pub const RUST_LCOV_REPORT: &str = ".coding-coverage.lcov";
pub const GO_PROFILE_REPORT: &str = ".coding-coverage-go.out";
pub const JS_BUN_COVERAGE_DIR: &str = ".coding-coverage-bun";
pub const C_GCOVR_REPORT: &str = ".coding-coverage-c.xml";
/// Java `JaCoCo` report written by `jacoco-maven-plugin` and by Gradle's `jacocoTestReport`
/// (with the XML report enabled by the runner-owned init script `.coding-jacoco.init.gradle`).
pub const JACOCO_REPORT: &str = "target/site/jacoco/jacoco.xml";
pub const GRADLE_JACOCO_REPORT: &str = "build/reports/jacoco/test/jacocoTestReport.xml";
/// C# coverlet results directory and the report file name inside it.
pub const COBERTURA_RESULTS_DIR: &str = ".coding-coverage";
pub const COBERTURA_REPORT: &str = "coverage.cobertura.xml";

/// One coverage metric: `covered / total` and its percentage (`None` when `total` is 0).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageMetric {
    pub covered: u64,
    pub total: u64,
    pub percent: Option<f64>,
}

impl CoverageMetric {
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn new(covered: u64, total: u64) -> Self {
        let percent = if total == 0 {
            None
        } else {
            Some(((covered as f64) * 10_000.0 / (total as f64)).round() / 100.0)
        };
        Self {
            covered,
            total,
            percent,
        }
    }

    fn add(&mut self, other: &Self) {
        self.covered = self.covered.saturating_add(other.covered);
        self.total = self.total.saturating_add(other.total);
        *self = Self::new(self.covered, self.total);
    }
}

/// Coverage of one file. A metric the tool did not report is absent.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileCoverage {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<CoverageMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<CoverageMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches: Option<CoverageMetric>,
    /// Bounded per-line hit map when the format carries line data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_hits: Option<LineHitMap>,
}

/// Summed metrics over every file in the report (before any file-list clipping).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CoverageTotals {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<CoverageMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<CoverageMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches: Option<CoverageMetric>,
}

/// The normalized `result.coverage` object.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageReport {
    /// The report was written, read back and parsed.
    pub computed: bool,
    /// Why coverage was not computed (or did not parse). Never a silent omission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Per-file coverage, sorted by path, bounded at [`MAX_COVERAGE_FILES`].
    pub files: Vec<FileCoverage>,
    /// Totals over every parsed file, even when `files` was clipped.
    pub totals: CoverageTotals,
    /// Whether `files` was clipped by the file cap (or the result-line budget).
    pub files_clipped: bool,
    /// Whether this report carries per-line hit data for patch coverage.
    #[serde(default)]
    pub line_hit_capability: LineHitCapability,
    /// Whether any file's line-hit map was clipped at [`MAX_LINE_HITS_PER_FILE`].
    #[serde(default)]
    pub line_hits_truncated: bool,
}

impl CoverageReport {
    /// An explicit uncomputed report carrying the reason.
    #[must_use]
    pub fn uncomputed(reason: impl Into<String>) -> Self {
        Self {
            computed: false,
            error: Some(reason.into()),
            files: Vec::new(),
            totals: CoverageTotals::default(),
            files_clipped: false,
            line_hit_capability: LineHitCapability::Unavailable,
            line_hits_truncated: false,
        }
    }

    fn with_line_hit_capability(mut self, capability: LineHitCapability) -> Self {
        self.line_hit_capability = capability;
        self.line_hits_truncated = self
            .files
            .iter()
            .any(|file| file.line_hits.as_ref().is_some_and(|map| map.truncated));
        self
    }
}

fn add_metric(slot: &mut Option<CoverageMetric>, value: Option<CoverageMetric>) {
    match (slot.as_mut(), value) {
        (Some(existing), Some(new)) => existing.add(&new),
        (None, Some(new)) => *slot = Some(new),
        _ => {}
    }
}

fn sum_files(files: &[FileCoverage]) -> CoverageTotals {
    let mut totals = CoverageTotals::default();
    for file in files {
        add_metric(&mut totals.lines, file.lines.clone());
        add_metric(&mut totals.functions, file.functions.clone());
        add_metric(&mut totals.branches, file.branches.clone());
    }
    totals
}

/// Sort, merge duplicate paths and bound the file list. Totals always describe every file.
fn build_report(
    computed: bool,
    error: Option<String>,
    files: Vec<FileCoverage>,
    totals: Option<CoverageTotals>,
) -> CoverageReport {
    let mut merged: BTreeMap<String, FileCoverage> = BTreeMap::new();
    for file in files {
        let key = file.path.clone();
        match merged.get_mut(&key) {
            Some(existing) => {
                add_metric(&mut existing.lines, file.lines);
                add_metric(&mut existing.functions, file.functions);
                add_metric(&mut existing.branches, file.branches);
                existing.line_hits = merge_line_hits(existing.line_hits.take(), file.line_hits);
            }
            None => {
                merged.insert(key, file);
            }
        }
    }
    let all: Vec<FileCoverage> = merged.into_values().collect();
    let totals = totals.unwrap_or_else(|| sum_files(&all));
    let total_files = all.len();
    let mut files = all;
    if files.len() > MAX_COVERAGE_FILES {
        files.truncate(MAX_COVERAGE_FILES);
    }
    let files_clipped = total_files > files.len();
    CoverageReport {
        computed,
        error,
        files,
        totals,
        files_clipped,
        line_hit_capability: LineHitCapability::Unavailable,
        line_hits_truncated: false,
    }
}

fn normalize_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .to_owned()
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn json_u64(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|v| u64::try_from(v).ok()))
        .or_else(|| {
            value
                .as_f64()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v as u64)
        })
}

fn json_metric(
    object: &serde_json::Value,
    covered_key: &str,
    total_key: &str,
) -> Option<CoverageMetric> {
    let total = object.get(total_key).and_then(json_u64)?;
    let covered = object.get(covered_key).and_then(json_u64).unwrap_or(0);
    Some(CoverageMetric::new(covered.min(total), total))
}

fn json_metrics_pair(
    object: &serde_json::Value,
    covered_key: &str,
    total_key: &str,
) -> Option<CoverageMetric> {
    if object.get(total_key).is_none() && object.get(covered_key).is_none() {
        return None;
    }
    let total = object.get(total_key).and_then(json_u64).unwrap_or(0);
    let covered = object.get(covered_key).and_then(json_u64).unwrap_or(0);
    Some(CoverageMetric::new(covered.min(total), total))
}

fn json_line(value: &serde_json::Value) -> Option<u32> {
    json_u64(value).and_then(|line| u32::try_from(line).ok())
}

fn record_json_lines(
    entry: &serde_json::Value,
    key: &str,
    hit: bool,
    hits: &mut LineHitBuilder,
) -> bool {
    let Some(entries) = entry.get(key).and_then(serde_json::Value::as_array) else {
        return false;
    };
    for value in entries {
        if let Some(line) = json_line(value) {
            hits.record(line, hit);
        }
    }
    true
}

// ── Python pytest-cov JSON ───────────────────────────────────────────────────────────────

/// Parse coverage.py's JSON report (`pytest --cov-report=json:…`).
#[must_use]
pub fn parse_pytest_json(text: &str) -> CoverageReport {
    if let Some(report) = oversized_coverage_json("pytest coverage JSON", text) {
        return report;
    }
    let doc: serde_json::Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            return CoverageReport::uncomputed(format!("pytest coverage JSON unreadable: {error}"));
        }
    };
    let Some(file_map) = doc.get("files").and_then(serde_json::Value::as_object) else {
        return CoverageReport::uncomputed("pytest coverage JSON has no files object");
    };
    let mut files = Vec::with_capacity(file_map.len());
    let mut any_line_data = false;
    for (path, entry) in file_map {
        let summary = entry.get("summary").unwrap_or(entry);
        let mut hits = LineHitBuilder::default();
        let has_executed = record_json_lines(entry, "executed_lines", true, &mut hits);
        let has_missing = record_json_lines(entry, "missing_lines", false, &mut hits);
        let line_data = has_executed || has_missing;
        any_line_data |= line_data;
        files.push(FileCoverage {
            path: normalize_path(path),
            lines: json_metric(summary, "covered_lines", "num_statements"),
            functions: json_metrics_pair(summary, "covered_functions", "num_functions"),
            branches: json_metrics_pair(summary, "covered_branches", "num_branches"),
            line_hits: line_data.then(|| hits.to_map()),
        });
    }
    let totals = doc.get("totals").map(|totals| CoverageTotals {
        lines: json_metric(totals, "covered_lines", "num_statements"),
        functions: json_metrics_pair(totals, "covered_functions", "num_functions"),
        branches: json_metrics_pair(totals, "covered_branches", "num_branches"),
    });
    let capability = if any_line_data {
        LineHitCapability::Available
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, totals).with_line_hit_capability(capability)
}

// ── LCOV (Rust cargo-llvm-cov, JS/bun, generic) ───────────────────────────────────────────

#[derive(Default)]
struct LcovRecord {
    path: String,
    lf: Option<u64>,
    lh: Option<u64>,
    fnf: Option<u64>,
    fnh: Option<u64>,
    brf: Option<u64>,
    brh: Option<u64>,
    da_total: u64,
    da_covered: u64,
    fnda_total: u64,
    fnda_covered: u64,
    brda_total: u64,
    brda_covered: u64,
    line_hits: LineHitBuilder,
}

fn lcov_record_to_file(record: &LcovRecord) -> FileCoverage {
    let line_total = record.lf.unwrap_or(record.da_total);
    let line_covered = record.lh.unwrap_or(record.da_covered);
    let fn_total = record.fnf.unwrap_or(record.fnda_total);
    let fn_covered = record.fnh.unwrap_or(record.fnda_covered);
    let br_total = record.brf.unwrap_or(record.brda_total);
    let br_covered = record.brh.unwrap_or(record.brda_covered);
    FileCoverage {
        path: normalize_path(&record.path),
        lines: (line_total > 0 || record.lf.is_some())
            .then(|| CoverageMetric::new(line_covered.min(line_total), line_total)),
        functions: (fn_total > 0 || record.fnf.is_some())
            .then(|| CoverageMetric::new(fn_covered.min(fn_total), fn_total)),
        branches: (br_total > 0 || record.brf.is_some())
            .then(|| CoverageMetric::new(br_covered.min(br_total), br_total)),
        line_hits: record
            .line_hits
            .is_used()
            .then(|| record.line_hits.to_map()),
    }
}

/// Parse an LCOV trace file (`SF:`/`LF:`/`LH:`/`FNF:`/`FNH:`/`BRF:`/`BRH:`/`DA:`/`FNDA:`).
#[must_use]
pub fn parse_lcov(text: &str) -> CoverageReport {
    let mut files = Vec::new();
    let mut current: Option<LcovRecord> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            if let Some(record) = current.take() {
                files.push(lcov_record_to_file(&record));
            }
            current = Some(LcovRecord {
                path: path.to_owned(),
                ..LcovRecord::default()
            });
            continue;
        }
        if line == "end_of_record" {
            if let Some(record) = current.take() {
                files.push(lcov_record_to_file(&record));
            }
            continue;
        }
        let Some(record) = current.as_mut() else {
            continue;
        };
        if let Some(value) = line.strip_prefix("LF:") {
            record.lf = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("LH:") {
            record.lh = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("FNF:") {
            record.fnf = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("FNH:") {
            record.fnh = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("BRF:") {
            record.brf = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("BRH:") {
            record.brh = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("DA:") {
            if let Some((line_no, hits)) = value.split_once(',') {
                record.da_total = record.da_total.saturating_add(1);
                let hit = hits.trim().parse::<i64>().is_ok_and(|hits| hits > 0);
                if hit {
                    record.da_covered = record.da_covered.saturating_add(1);
                }
                if let Ok(line_no) = line_no.trim().parse::<u32>() {
                    record.line_hits.record(line_no, hit);
                }
            }
        } else if let Some(value) = line.strip_prefix("FNDA:") {
            if let Some((hits, _)) = value.split_once(',') {
                record.fnda_total = record.fnda_total.saturating_add(1);
                if hits.trim().parse::<i64>().is_ok_and(|hits| hits > 0) {
                    record.fnda_covered = record.fnda_covered.saturating_add(1);
                }
            }
        } else if let Some(value) = line.strip_prefix("BRDA:") {
            record.brda_total = record.brda_total.saturating_add(1);
            if let Some((_, taken)) = value.rsplit_once(',') {
                let taken = taken.trim();
                let hit = taken != "-" && taken.parse::<i64>().is_ok_and(|taken| taken > 0);
                if hit {
                    record.brda_covered = record.brda_covered.saturating_add(1);
                }
            }
        }
    }
    if let Some(record) = current.take() {
        files.push(lcov_record_to_file(&record));
    }
    if files.is_empty() {
        return CoverageReport::uncomputed("lcov report contained no SF records");
    }
    let any_line_data = files.iter().any(|file| file.line_hits.is_some());
    let capability = if any_line_data {
        LineHitCapability::Available
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, None).with_line_hit_capability(capability)
}

// ── Rust cargo-llvm-cov JSON export ───────────────────────────────────────────────────────

fn llvm_metrics(
    summary: &serde_json::Value,
) -> (
    Option<CoverageMetric>,
    Option<CoverageMetric>,
    Option<CoverageMetric>,
) {
    let metric = |name: &str| {
        let object = summary.get(name)?;
        let total = object.get("count").and_then(json_u64)?;
        let covered = object.get("covered").and_then(json_u64).unwrap_or(0);
        Some(CoverageMetric::new(covered.min(total), total))
    };
    (metric("lines"), metric("functions"), metric("branches"))
}

/// Parse `cargo llvm-cov export --format=json` (llvm.coverage.json.export).
#[must_use]
pub fn parse_llvm_cov_json(text: &str) -> CoverageReport {
    if let Some(report) = oversized_coverage_json("llvm-cov JSON", text) {
        return report;
    }
    let doc: serde_json::Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            return CoverageReport::uncomputed(format!("llvm-cov JSON unreadable: {error}"));
        }
    };
    let Some(data) = doc
        .get("data")
        .and_then(serde_json::Value::as_array)
        .and_then(|data| data.first())
    else {
        return CoverageReport::uncomputed("llvm-cov JSON has no data[0]");
    };
    let mut files = Vec::new();
    let mut any_line_data = false;
    if let Some(entries) = data.get("files").and_then(serde_json::Value::as_array) {
        for entry in entries {
            let Some(filename) = entry.get("filename").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let summary = entry.get("summary").unwrap_or(&serde_json::Value::Null);
            let (lines, functions, branches) = llvm_metrics(summary);
            let mut hits = LineHitBuilder::default();
            let mut has_segments = false;
            if let Some(segments) = entry.get("segments").and_then(serde_json::Value::as_array) {
                for segment in segments {
                    let Some(values) = segment.as_array() else {
                        continue;
                    };
                    if values.len() < 6 {
                        continue;
                    }
                    let has_count = values[3]
                        .as_bool()
                        .unwrap_or_else(|| json_u64(&values[3]).unwrap_or(0) > 0);
                    if !has_count {
                        continue;
                    }
                    let Some(line) = json_line(&values[0]).filter(|line| *line > 0) else {
                        continue;
                    };
                    let count = json_u64(&values[2]).unwrap_or(0);
                    hits.record(line, count > 0);
                    has_segments = true;
                }
            }
            any_line_data |= has_segments;
            files.push(FileCoverage {
                path: normalize_path(filename),
                lines,
                functions,
                branches,
                line_hits: has_segments.then(|| hits.to_map()),
            });
        }
    }
    let totals = data.get("totals").map(|summary| {
        let (lines, functions, branches) = llvm_metrics(summary);
        CoverageTotals {
            lines,
            functions,
            branches,
        }
    });
    if files.is_empty() && totals.is_none() {
        return CoverageReport::uncomputed("llvm-cov JSON has neither files nor totals");
    }
    let capability = if any_line_data {
        LineHitCapability::Derived
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, totals).with_line_hit_capability(capability)
}

// ── Go coverprofile ───────────────────────────────────────────────────────────────────────

fn go_span_lines(span: &str) -> Option<(u32, u32)> {
    let (start, end) = span.split_once(',')?;
    let start_line = start.split('.').next()?.parse::<u32>().ok()?;
    let end_line = end.split('.').next()?.parse::<u32>().ok()?;
    (start_line > 0 && end_line >= start_line).then_some((start_line, end_line))
}

/// Parse a Go `-coverprofile` (`file:startLine.startCol,endLine.endCol numStmt count`).
#[must_use]
pub fn parse_go_coverprofile(text: &str) -> CoverageReport {
    let mut per_file: BTreeMap<String, (u64, u64, LineHitBuilder)> = BTreeMap::new();
    for raw in text.lines() {
        let block = raw.trim();
        if block.is_empty() || block.starts_with("mode:") {
            continue;
        }
        let Some((path, rest)) = block.rsplit_once(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(span) = fields.next() else {
            continue;
        };
        let Some(statements) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        let Some(count) = fields.next().and_then(|value| value.parse::<f64>().ok()) else {
            continue;
        };
        let entry = per_file.entry(normalize_path(path)).or_default();
        entry.1 = entry.1.saturating_add(statements);
        let hit = count > 0.0;
        if hit {
            entry.0 = entry.0.saturating_add(statements);
        }
        if let Some((start_line, end_line)) = go_span_lines(span) {
            let cap = u32::try_from(MAX_LINE_HITS_PER_FILE).unwrap_or(u32::MAX);
            let span_len = end_line.saturating_sub(start_line).saturating_add(1);
            let capped = span_len > cap;
            let last = if capped {
                start_line.saturating_add(cap)
            } else {
                end_line
            };
            for line_no in start_line..=last {
                entry.2.record(line_no, hit);
            }
            if capped {
                entry.2.truncated = true;
            }
        }
    }
    if per_file.is_empty() {
        return CoverageReport::uncomputed("go coverprofile contained no coverage blocks");
    }
    let files: Vec<FileCoverage> = per_file
        .into_iter()
        .map(|(path, (covered, total, hits))| FileCoverage {
            path,
            lines: Some(CoverageMetric::new(covered, total)),
            functions: None,
            branches: None,
            line_hits: hits.is_used().then(|| hits.to_map()),
        })
        .collect();
    let any_line_data = files.iter().any(|file| file.line_hits.is_some());
    let capability = if any_line_data {
        LineHitCapability::Derived
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, None).with_line_hit_capability(capability)
}

// ── Istanbul JSON (JS/bun coverage-final or json-summary) ─────────────────────────────────

fn istanbul_summary_metric(entry: &serde_json::Value) -> Option<CoverageMetric> {
    let total = entry.get("total").and_then(json_u64)?;
    let covered = entry.get("covered").and_then(json_u64).unwrap_or(0);
    Some(CoverageMetric::new(covered.min(total), total))
}

/// Parse Istanbul coverage JSON: either `coverage-final.json` (`s`/`f`/`b` maps) or
/// `coverage-summary.json` (`lines`/`functions`/`branches` with `total`/`covered`).
#[must_use]
#[allow(clippy::too_many_lines)] // reason: two JSON shapes (summary and final) share one parser.
pub fn parse_istanbul_json(text: &str) -> CoverageReport {
    if let Some(report) = oversized_coverage_json("Istanbul coverage JSON", text) {
        return report;
    }
    let doc: serde_json::Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            return CoverageReport::uncomputed(format!(
                "Istanbul coverage JSON unreadable: {error}"
            ));
        }
    };
    let Some(object) = doc.as_object() else {
        return CoverageReport::uncomputed("Istanbul coverage JSON is not an object");
    };
    // json-summary form: a top-level "total" entry alongside one entry per file.
    if let Some(total) = object.get("total")
        && total.get("lines").is_some()
        && total
            .get("lines")
            .and_then(|lines| lines.get("total"))
            .is_some()
    {
        let mut files = Vec::new();
        for (path, entry) in object {
            if path == "total" {
                continue;
            }
            files.push(FileCoverage {
                path: normalize_path(path),
                lines: entry.get("lines").and_then(istanbul_summary_metric),
                functions: entry.get("functions").and_then(istanbul_summary_metric),
                branches: entry.get("branches").and_then(istanbul_summary_metric),
                line_hits: None,
            });
        }
        let totals = CoverageTotals {
            lines: total.get("lines").and_then(istanbul_summary_metric),
            functions: total.get("functions").and_then(istanbul_summary_metric),
            branches: total.get("branches").and_then(istanbul_summary_metric),
        };
        return build_report(true, None, files, Some(totals))
            .with_line_hit_capability(LineHitCapability::Unavailable);
    }
    // coverage-final form: path -> {s: {id: hits}, f: {id: hits}, b: {id: [hits, ...]}}.
    let mut files = Vec::new();
    let mut any_line_data = false;
    for (path, entry) in object {
        let Some(entry_object) = entry.as_object() else {
            continue;
        };
        let Some(statements) = entry_object.get("s").and_then(serde_json::Value::as_object) else {
            continue;
        };
        let s_total = statements.len() as u64;
        let s_covered = statements
            .values()
            .filter(|v| json_u64(v).is_some_and(|n| n > 0))
            .count() as u64;
        let functions = entry_object
            .get("f")
            .and_then(serde_json::Value::as_object)
            .map(|map| {
                let total = map.len() as u64;
                let covered = map
                    .values()
                    .filter(|v| json_u64(v).is_some_and(|n| n > 0))
                    .count() as u64;
                CoverageMetric::new(covered, total)
            });
        let branches = entry_object
            .get("b")
            .and_then(serde_json::Value::as_object)
            .map(|map| {
                let mut total = 0u64;
                let mut covered = 0u64;
                for value in map.values() {
                    if let Some(counts) = value.as_array() {
                        total = total.saturating_add(counts.len() as u64);
                        covered = covered.saturating_add(
                            counts
                                .iter()
                                .filter(|v| json_u64(v).is_some_and(|n| n > 0))
                                .count() as u64,
                        );
                    } else if let Some(hits) = json_u64(value) {
                        total = total.saturating_add(1);
                        if hits > 0 {
                            covered = covered.saturating_add(1);
                        }
                    }
                }
                CoverageMetric::new(covered, total)
            });
        let mut line_hits = LineHitBuilder::default();
        let mut has_line_data = false;
        if let Some(statement_map) = entry_object
            .get("statementMap")
            .and_then(serde_json::Value::as_object)
        {
            for (id, hits_value) in statements {
                let line = statement_map
                    .get(id)
                    .and_then(|statement| statement.get("start"))
                    .and_then(|start| start.get("line"))
                    .and_then(json_line);
                if let Some(line) = line {
                    let hit = json_u64(hits_value).is_some_and(|count| count > 0);
                    line_hits.record(line, hit);
                    has_line_data = true;
                }
            }
        }
        any_line_data |= has_line_data;
        files.push(FileCoverage {
            path: normalize_path(path),
            lines: Some(CoverageMetric::new(s_covered, s_total)),
            functions,
            branches,
            line_hits: has_line_data.then(|| line_hits.to_map()),
        });
    }
    if files.is_empty() {
        return CoverageReport::uncomputed("Istanbul coverage JSON contained no file entries");
    }
    let capability = if any_line_data {
        LineHitCapability::Available
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, None).with_line_hit_capability(capability)
}

// ── Small XML helpers (no XML crate; the reports are flat attribute-bearing tags) ─────────

fn xml_attr(tag: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let mut search = 0usize;
    while let Some(relative) = tag[search..].find(&needle) {
        let index = search + relative;
        let boundary_ok = index == 0
            || tag.as_bytes()[index - 1].is_ascii_whitespace()
            || tag.as_bytes()[index - 1] == b'<';
        if boundary_ok {
            let start = index + needle.len();
            let end = tag[start..].find('"')?;
            return Some(tag[start..start + end].to_owned());
        }
        search = index + 1;
    }
    None
}

fn is_tag_boundary(byte: Option<u8>) -> bool {
    matches!(byte, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
}

/// Every `<name …>…</name>` (or self-closing `<name …/>`) element: `(open tag, inner text)`.
fn blocks<'a>(text: &'a str, name: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let open_prefix = format!("<{name}");
    let close_tag = format!("</{name}>");
    let mut pos = 0usize;
    while let Some(relative) = text[pos..].find(&open_prefix) {
        let start = pos + relative;
        let after = start + open_prefix.len();
        if !is_tag_boundary(text.as_bytes().get(after).copied()) {
            pos = after;
            continue;
        }
        let Some(gt_relative) = text[start..].find('>') else {
            break;
        };
        let open_end = start + gt_relative + 1;
        let open_tag = &text[start..open_end];
        if open_tag.trim_end().ends_with("/>") {
            out.push((open_tag, ""));
            pos = open_end;
            continue;
        }
        if let Some(close_relative) = text[open_end..].find(&close_tag) {
            let close_start = open_end + close_relative;
            out.push((open_tag, &text[open_end..close_start]));
            pos = close_start + close_tag.len();
        } else {
            break;
        }
    }
    out
}

fn remove_blocks(text: &str, name: &str) -> String {
    let mut out = String::new();
    let open_prefix = format!("<{name}");
    let close_tag = format!("</{name}>");
    let mut pos = 0usize;
    while let Some(relative) = text[pos..].find(&open_prefix) {
        let start = pos + relative;
        let after = start + open_prefix.len();
        if !is_tag_boundary(text.as_bytes().get(after).copied()) {
            out.push_str(&text[pos..after]);
            pos = after;
            continue;
        }
        out.push_str(&text[pos..start]);
        let Some(gt_relative) = text[start..].find('>') else {
            return out;
        };
        let open_end = start + gt_relative + 1;
        if text[start..open_end].trim_end().ends_with("/>") {
            pos = open_end;
            continue;
        }
        if let Some(close_relative) = text[open_end..].find(&close_tag) {
            pos = open_end + close_relative + close_tag.len();
        } else {
            return out;
        }
    }
    out.push_str(&text[pos..]);
    out
}

// ── Java JaCoCo XML ───────────────────────────────────────────────────────────────────────

/// Parse a `JaCoCo` XML report (`target/site/jacoco/jacoco.xml`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn parse_jacoco_xml(text: &str) -> CoverageReport {
    let packages = blocks(text, "package");
    let mut files = Vec::new();
    let mut any_line_data = false;
    let package_list: Vec<(&str, &str)> = if packages.is_empty() {
        vec![("", text)]
    } else {
        packages
    };
    for (package_open, package_inner) in package_list {
        let package_name = xml_attr(package_open, "name").unwrap_or_default();
        let mut methods_by_file: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (class_open, class_inner) in blocks(package_inner, "class") {
            let Some(source) = xml_attr(class_open, "sourcefilename") else {
                continue;
            };
            let direct = remove_blocks(class_inner, "method");
            for (counter_open, _) in blocks(&direct, "counter") {
                if xml_attr(counter_open, "type").as_deref() != Some("METHOD") {
                    continue;
                }
                let missed = xml_attr(counter_open, "missed")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let covered = xml_attr(counter_open, "covered")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let entry = methods_by_file.entry(source.clone()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(covered);
                entry.1 = entry.1.saturating_add(missed.saturating_add(covered));
            }
        }
        for (source_open, source_inner) in blocks(package_inner, "sourcefile") {
            let Some(name) = xml_attr(source_open, "name") else {
                continue;
            };
            let mut line_total = 0u64;
            let mut line_covered = 0u64;
            let mut branch_total = 0u64;
            let mut branch_covered = 0u64;
            let mut line_hits = LineHitBuilder::default();
            let mut has_line_data = false;
            for (line_open, _) in blocks(source_inner, "line") {
                line_total = line_total.saturating_add(1);
                let ci = xml_attr(line_open, "ci")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                if ci > 0 {
                    line_covered = line_covered.saturating_add(1);
                }
                if let Some(nr) = xml_attr(line_open, "nr").and_then(|v| v.parse::<u32>().ok()) {
                    line_hits.record(nr, ci > 0);
                    has_line_data = true;
                }
                let mb = xml_attr(line_open, "mb")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let cb = xml_attr(line_open, "cb")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                if mb + cb > 0 {
                    branch_total = branch_total.saturating_add(mb + cb);
                    branch_covered = branch_covered.saturating_add(cb);
                }
            }
            any_line_data |= has_line_data;
            let path = if package_name.is_empty() {
                name.clone()
            } else {
                format!("{package_name}/{name}")
            };
            let functions = methods_by_file
                .get(&name)
                .map(|(covered, total)| CoverageMetric::new((*covered).min(*total), *total));
            files.push(FileCoverage {
                path: normalize_path(&path),
                lines: (line_total > 0).then(|| CoverageMetric::new(line_covered, line_total)),
                functions,
                branches: (branch_total > 0)
                    .then(|| CoverageMetric::new(branch_covered, branch_total)),
                line_hits: has_line_data.then(|| line_hits.to_map()),
            });
        }
    }
    if files.is_empty() {
        return CoverageReport::uncomputed("JaCoCo XML contained no sourcefile elements");
    }
    let capability = if any_line_data {
        LineHitCapability::Available
    } else {
        LineHitCapability::Unavailable
    };
    // Prefer the report-level counters when present, else sum the files.
    let top_level = remove_blocks(text, "package");
    let mut totals = CoverageTotals::default();
    for (counter_open, _) in blocks(&top_level, "counter") {
        let missed = xml_attr(counter_open, "missed")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let covered = xml_attr(counter_open, "covered")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let metric = Some(CoverageMetric::new(covered, missed.saturating_add(covered)));
        match xml_attr(counter_open, "type").as_deref() {
            Some("LINE") => totals.lines = metric,
            Some("METHOD") => totals.functions = metric,
            Some("BRANCH") => totals.branches = metric,
            _ => {}
        }
    }
    let totals =
        if totals.lines.is_some() || totals.functions.is_some() || totals.branches.is_some() {
            totals
        } else {
            sum_files(&files)
        };
    build_report(true, None, files, Some(totals)).with_line_hit_capability(capability)
}

// ── Cobertura XML (C gcovr, C# coverlet) ──────────────────────────────────────────────────

fn parse_condition_coverage(value: &str) -> Option<(u64, u64)> {
    let open = value.find('(')?;
    let close = value[open..].find(')')? + open;
    let inner = &value[open + 1..close];
    let (covered, total) = inner.split_once('/')?;
    Some((covered.trim().parse().ok()?, total.trim().parse().ok()?))
}

/// Parse a Cobertura XML report (C `gcovr --xml`, C# coverlet).
#[must_use]
pub fn parse_cobertura_xml(text: &str) -> CoverageReport {
    let mut files = Vec::new();
    let mut any_line_data = false;
    for (class_open, class_inner) in blocks(text, "class") {
        let Some(filename) = xml_attr(class_open, "filename") else {
            continue;
        };
        let lines_scope = blocks(class_inner, "lines")
            .into_iter()
            .next()
            .map_or(class_inner, |(_, inner)| inner);
        let mut line_total = 0u64;
        let mut line_covered = 0u64;
        let mut branch_total = 0u64;
        let mut branch_covered = 0u64;
        let mut saw_branch = false;
        let mut line_hits = LineHitBuilder::default();
        let mut has_line_data = false;
        for (line_open, _) in blocks(lines_scope, "line") {
            let hit_count = xml_attr(line_open, "hits")
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0);
            line_total = line_total.saturating_add(1);
            if hit_count > 0.0 {
                line_covered = line_covered.saturating_add(1);
            }
            if let Some(number) = xml_attr(line_open, "number").and_then(|v| v.parse::<u32>().ok())
            {
                line_hits.record(number, hit_count > 0.0);
                has_line_data = true;
            }
            if xml_attr(line_open, "branch").as_deref() == Some("true") {
                saw_branch = true;
                if let Some(condition) = xml_attr(line_open, "condition-coverage")
                    .and_then(|v| parse_condition_coverage(&v))
                {
                    branch_covered = branch_covered.saturating_add(condition.0);
                    branch_total = branch_total.saturating_add(condition.1);
                } else {
                    branch_total = branch_total.saturating_add(1);
                    if hit_count > 0.0 {
                        branch_covered = branch_covered.saturating_add(1);
                    }
                }
            }
        }
        any_line_data |= has_line_data;
        files.push(FileCoverage {
            path: normalize_path(&filename),
            lines: (line_total > 0).then(|| CoverageMetric::new(line_covered, line_total)),
            functions: None,
            branches: saw_branch.then(|| CoverageMetric::new(branch_covered, branch_total)),
            line_hits: has_line_data.then(|| line_hits.to_map()),
        });
    }
    if files.is_empty() {
        return CoverageReport::uncomputed("Cobertura XML contained no class elements");
    }
    let capability = if any_line_data {
        LineHitCapability::Available
    } else {
        LineHitCapability::Unavailable
    };
    build_report(true, None, files, None).with_line_hit_capability(capability)
}

/// gcovr's XML output is Cobertura XML; kept as its own name for the C profile.
#[must_use]
pub fn parse_gcovr_xml(text: &str) -> CoverageReport {
    parse_cobertura_xml(text)
}

// ── Reading report files and normalizing per profile ─────────────────────────────────────

fn read_report_text(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|error| {
        format!(
            "coverage report {} was not written: {error}",
            path.display()
        )
    })?;
    if meta.len() > MAX_COVERAGE_REPORT_BYTES {
        return Err(format!(
            "coverage report {} is {} bytes, over the {MAX_COVERAGE_REPORT_BYTES}-byte cap",
            path.display(),
            meta.len()
        ));
    }
    let bytes =
        std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn parse_json_or_lcov(text: &str, json: fn(&str) -> CoverageReport) -> CoverageReport {
    if text.trim_start().starts_with('{') {
        json(text)
    } else {
        parse_lcov(text)
    }
}

/// Read the report a profile's coverage step writes under `plan_dir` and normalize it.
///
/// Never silently omits: a missing tool report, an unsupported package manager, or an unreadable
/// file yields `computed: false` with the reason in `error`.
#[must_use]
pub fn read_profile_report(
    profile: Profile,
    plan_dir: &Path,
    js: JsManager,
    _c: CBuild,
) -> CoverageReport {
    match profile {
        Profile::Rust => {
            let path = plan_dir.join(RUST_LCOV_REPORT);
            match read_report_text(&path) {
                Ok(text) => parse_json_or_lcov(&text, parse_llvm_cov_json),
                Err(reason) => CoverageReport::uncomputed(format!(
                    "{reason} (is cargo-llvm-cov installed in the runner image?)"
                )),
            }
        }
        Profile::Python => {
            let path = plan_dir.join(PYTEST_JSON_REPORT);
            match read_report_text(&path) {
                Ok(text) => parse_pytest_json(&text),
                Err(reason) => CoverageReport::uncomputed(format!(
                    "{reason} (pytest-cov is injected with `uv run --with pytest-cov`; the \
                     report is written to {PYTEST_JSON_REPORT})"
                )),
            }
        }
        Profile::Go => {
            let path = plan_dir.join(GO_PROFILE_REPORT);
            match read_report_text(&path) {
                Ok(text) => parse_go_coverprofile(&text),
                Err(reason) => CoverageReport::uncomputed(reason),
            }
        }
        Profile::Js => {
            if js != JsManager::Bun {
                return CoverageReport::uncomputed(format!(
                    "js coverage is only supported for bun-managed repositories (detected {})",
                    js.as_str()
                ));
            }
            let dir = plan_dir.join(JS_BUN_COVERAGE_DIR);
            let primary = dir.join("lcov.info");
            let path = if primary.is_file() {
                primary
            } else {
                plan_dir.join("coverage").join("lcov.info")
            };
            match read_report_text(&path) {
                Ok(text) => parse_json_or_lcov(&text, parse_istanbul_json),
                Err(reason) => CoverageReport::uncomputed(format!(
                    "{reason} (bun test --coverage writes lcov.info under {JS_BUN_COVERAGE_DIR})"
                )),
            }
        }
        Profile::C => {
            let path = plan_dir.join(C_GCOVR_REPORT);
            match read_report_text(&path) {
                Ok(text) => parse_gcovr_xml(&text),
                Err(reason) => CoverageReport::uncomputed(format!(
                    "{reason} (gcovr must be installed in the runner image for C coverage)"
                )),
            }
        }
        Profile::Java => read_jacoco_report(plan_dir),
        Profile::CSharp => read_cobertura_report(plan_dir),
    }
}

/// Read a `JaCoCo` XML report at the Maven or Gradle conventional path.
#[must_use]
pub fn read_jacoco_report(plan_dir: &Path) -> CoverageReport {
    let maven = plan_dir.join(JACOCO_REPORT);
    let gradle = plan_dir.join(GRADLE_JACOCO_REPORT);
    let path = if maven.is_file() {
        maven
    } else if gradle.is_file() {
        gradle
    } else {
        return CoverageReport::uncomputed(
            "no JaCoCo report was written: Maven coverage runs jacoco-maven-plugin prepare-agent/test/\
             report; Gradle coverage needs the jacoco plugin and runs with the runner-owned \
             .coding-jacoco.init.gradle so test jacocoTestReport writes \
             build/reports/jacoco/test/jacocoTestReport.xml",
        );
    };
    match read_report_text(&path) {
        Ok(text) => parse_jacoco_xml(&text),
        Err(reason) => CoverageReport::uncomputed(reason),
    }
}

/// Find `name` below `dir`, bounded to a small directory walk.
fn find_file_named(dir: &Path, name: &str, depth: usize) -> Option<std::path::PathBuf> {
    if depth == 0 || !dir.is_dir() {
        return None;
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type().ok()?;
        if file_type.is_file() && entry.file_name().to_string_lossy() == name {
            return Some(path);
        }
        if file_type.is_dir()
            && let Some(found) = find_file_named(&path, name, depth - 1)
        {
            return Some(found);
        }
    }
    None
}

/// Read the coverlet `XPlat Code Coverage` Cobertura report under `.coding-coverage/`.
#[must_use]
pub fn read_cobertura_report(plan_dir: &Path) -> CoverageReport {
    let results = plan_dir.join(COBERTURA_RESULTS_DIR);
    let path = find_file_named(&results, COBERTURA_REPORT, 6).or_else(|| {
        let direct = plan_dir.join(COBERTURA_REPORT);
        direct.is_file().then_some(direct)
    });
    let Some(path) = path else {
        return CoverageReport::uncomputed(format!(
            "no Cobertura report was written under {COBERTURA_RESULTS_DIR}/: dotnet test runs \
             --collect:XPlat Code Coverage and the test project needs the coverlet.collector \
             package"
        ));
    };
    match read_report_text(&path) {
        Ok(text) => parse_cobertura_xml(&text),
        Err(reason) => CoverageReport::uncomputed(reason),
    }
}

/// Remove the report files a coverage run wrote under `plan_dir` after they were read.
pub fn cleanup_profile_report(profile: Profile, plan_dir: &Path, js: JsManager, _c: CBuild) {
    match profile {
        Profile::Rust => {
            let _ = std::fs::remove_file(plan_dir.join(RUST_LCOV_REPORT));
        }
        Profile::Python => {
            let _ = std::fs::remove_file(plan_dir.join(PYTEST_JSON_REPORT));
        }
        Profile::Go => {
            let _ = std::fs::remove_file(plan_dir.join(GO_PROFILE_REPORT));
        }
        Profile::Js => {
            if js == JsManager::Bun {
                let _ = std::fs::remove_dir_all(plan_dir.join(JS_BUN_COVERAGE_DIR));
            }
        }
        Profile::C => {
            let _ = std::fs::remove_file(plan_dir.join(C_GCOVR_REPORT));
        }
        Profile::Java => {
            let _ = std::fs::remove_file(plan_dir.join(JACOCO_REPORT));
            let _ = std::fs::remove_file(plan_dir.join(GRADLE_JACOCO_REPORT));
            let _ = std::fs::remove_file(plan_dir.join(crate::runner::GRADLE_JACOCO_INIT_SCRIPT));
        }
        Profile::CSharp => {
            let _ = std::fs::remove_dir_all(plan_dir.join(COBERTURA_RESULTS_DIR));
            let _ = std::fs::remove_file(plan_dir.join(COBERTURA_REPORT));
        }
    }
}

/// Combine per-source reports into one normalized report. One report passes through unchanged;
/// several merge their files (prefixing named sources) and totals; if any source failed to
/// compute, the merged report is `computed: false` with every reason preserved.
#[must_use]
pub fn merge_coverage(mut reports: Vec<(Option<String>, CoverageReport)>) -> CoverageReport {
    if reports.is_empty() {
        return CoverageReport::uncomputed(
            "coverage was requested but no source produced a report",
        );
    }
    if reports.len() == 1
        && let Some((_, report)) = reports.pop()
    {
        return report;
    }
    let multi = reports.len() > 1;
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut all_computed = true;
    let mut clipped = false;
    let mut totals = CoverageTotals::default();
    let mut line_hit_capability = LineHitCapability::Unavailable;
    for (source, report) in reports {
        clipped = clipped || report.files_clipped;
        match report.line_hit_capability {
            LineHitCapability::Available => line_hit_capability = LineHitCapability::Available,
            LineHitCapability::Derived if line_hit_capability == LineHitCapability::Unavailable => {
                line_hit_capability = LineHitCapability::Derived;
            }
            _ => {}
        }
        add_metric(&mut totals.lines, report.totals.lines);
        add_metric(&mut totals.functions, report.totals.functions);
        add_metric(&mut totals.branches, report.totals.branches);
        if !report.computed {
            all_computed = false;
            if let Some(error) = report.error {
                match &source {
                    Some(name) if multi => errors.push(format!("source {name:?}: {error}")),
                    _ => errors.push(error),
                }
            }
        }
        for mut file in report.files {
            if multi && let Some(name) = &source {
                file.path = format!("{name}/{}", file.path);
            }
            files.push(file);
        }
    }
    let error = if all_computed {
        None
    } else {
        Some(errors.join("; "))
    };
    let mut report = build_report(all_computed, error, files, Some(totals))
        .with_line_hit_capability(line_hit_capability);
    report.files_clipped = report.files_clipped || clipped;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pytest_json_parses_lines_functions_and_branches() {
        let fixture = r#"{
            "meta": {"version": "7.6.0"},
            "files": {
                "src/app.py": {
                    "summary": {
                        "covered_lines": 8, "num_statements": 10,
                        "covered_functions": 1, "num_functions": 2,
                        "covered_branches": 1, "num_branches": 4
                    }
                }
            },
            "totals": {
                "covered_lines": 8, "num_statements": 10,
                "covered_functions": 1, "num_functions": 2,
                "covered_branches": 1, "num_branches": 4
            }
        }"#;
        let report = parse_pytest_json(fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "src/app.py");
        assert_eq!(report.files[0].lines, Some(CoverageMetric::new(8, 10)));
        assert_eq!(report.files[0].functions, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.files[0].branches, Some(CoverageMetric::new(1, 4)));
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(8, 10)));
        assert!(!report.files_clipped);
    }

    #[test]
    fn malformed_pytest_json_is_an_explicit_uncomputed_report() {
        let report = parse_pytest_json("{not json");
        assert!(!report.computed);
        assert!(report.error.is_some());
        assert_eq!(report.files.len(), 0);
    }

    #[test]
    fn oversized_json_coverage_reports_are_rejected_before_parsing() {
        let oversized = " ".repeat(MAX_COVERAGE_JSON_BYTES + 1);
        for report in [
            parse_pytest_json(&oversized),
            parse_llvm_cov_json(&oversized),
            parse_istanbul_json(&oversized),
        ] {
            assert!(!report.computed);
            assert!(
                report
                    .error
                    .as_deref()
                    .is_some_and(|reason| reason.contains("over the")),
                "expected an input-size refusal: {:?}",
                report.error
            );
            assert_eq!(report.files.len(), 0);
        }
    }

    #[test]
    fn lcov_parses_lines_functions_and_branches() {
        let fixture = "TN:\nSF:src/lib.rs\nFN:1,add\nFNDA:1,add\nFNF:2\nFNH:1\n\
                       BRDA:2,0,0,1\nBRDA:2,0,1,-\nBRF:2\nBRH:1\n\
                       DA:1,1\nDA:2,0\nDA:3,4\nLF:3\nLH:2\nend_of_record\n";
        let report = parse_lcov(fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        let file = &report.files[0];
        assert_eq!(file.path, "src/lib.rs");
        assert_eq!(file.lines, Some(CoverageMetric::new(2, 3)));
        assert_eq!(file.functions, Some(CoverageMetric::new(1, 2)));
        assert_eq!(file.branches, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(2, 3)));
    }

    #[test]
    fn lcov_without_records_is_uncomputed() {
        let report = parse_lcov("TN:\n");
        assert!(!report.computed);
        assert!(report.error.is_some());
    }

    #[test]
    fn llvm_cov_json_parses_export() {
        let fixture = r#"{
            "type": "llvm.coverage.json.export",
            "version": "2.0.1",
            "data": [{
                "files": [{
                    "filename": "src/lib.rs",
                    "summary": {
                        "lines": {"count": 10, "covered": 8},
                        "functions": {"count": 3, "covered": 2},
                        "branches": {"count": 4, "covered": 1}
                    }
                }],
                "totals": {
                    "lines": {"count": 10, "covered": 8},
                    "functions": {"count": 3, "covered": 2},
                    "branches": {"count": 4, "covered": 1}
                }
            }]
        }"#;
        let report = parse_llvm_cov_json(fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].lines, Some(CoverageMetric::new(8, 10)));
        assert_eq!(report.totals.functions, Some(CoverageMetric::new(2, 3)));
        assert_eq!(report.totals.branches, Some(CoverageMetric::new(1, 4)));
    }

    #[test]
    fn go_coverprofile_aggregates_statements_per_file() {
        let fixture = "mode: set\n\
            example.com/pkg/a.go:1.1,2.10 2 1\n\
            example.com/pkg/a.go:3.1,4.2 3 0\n\
            example.com/pkg/b.go:1.1,1.9 1 1\n";
        let report = parse_go_coverprofile(fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 2);
        let a = report
            .files
            .iter()
            .find(|file| file.path.ends_with("a.go"))
            .expect("a.go");
        assert_eq!(a.lines, Some(CoverageMetric::new(2, 5)));
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(3, 6)));
    }

    #[test]
    fn istanbul_final_and_summary_json_parse() {
        let final_fixture = r#"{
            "src/a.ts": {
                "s": {"0": 1, "1": 0},
                "f": {"0": 2},
                "b": {"0": [1, 0, 3]}
            }
        }"#;
        let report = parse_istanbul_json(final_fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].lines, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.files[0].functions, Some(CoverageMetric::new(1, 1)));
        assert_eq!(report.files[0].branches, Some(CoverageMetric::new(2, 3)));

        let summary_fixture = r#"{
            "total": {
                "lines": {"total": 10, "covered": 5, "pct": 50},
                "functions": {"total": 2, "covered": 1, "pct": 50},
                "branches": {"total": 4, "covered": 0, "pct": 0}
            },
            "src/a.ts": {
                "lines": {"total": 10, "covered": 5, "pct": 50},
                "functions": {"total": 2, "covered": 1, "pct": 50},
                "branches": {"total": 4, "covered": 0, "pct": 0}
            }
        }"#;
        let report = parse_istanbul_json(summary_fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(5, 10)));
        assert_eq!(report.files.len(), 1);
    }

    #[test]
    fn jacoco_xml_parses_lines_branches_functions_and_totals() {
        let fixture = r#"<?xml version="1.0" encoding="UTF-8"?>
<report name="demo">
  <package name="com/example">
    <class name="com/example/Foo" sourcefilename="Foo.java">
      <method name="run" desc="()V">
        <counter type="METHOD" missed="0" covered="1"/>
      </method>
      <counter type="METHOD" missed="1" covered="2"/>
      <counter type="LINE" missed="1" covered="1"/>
    </class>
    <sourcefile name="Foo.java">
      <line nr="1" mi="0" ci="3" mb="0" cb="2"/>
      <line nr="2" mi="2" ci="0" mb="1" cb="0"/>
    </sourcefile>
  </package>
  <counter type="LINE" missed="1" covered="1"/>
  <counter type="METHOD" missed="1" covered="2"/>
  <counter type="BRANCH" missed="1" covered="2"/>
</report>"#;
        let report = parse_jacoco_xml(fixture);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        let file = &report.files[0];
        assert_eq!(file.path, "com/example/Foo.java");
        assert_eq!(file.lines, Some(CoverageMetric::new(1, 2)));
        assert_eq!(file.branches, Some(CoverageMetric::new(2, 3)));
        assert_eq!(file.functions, Some(CoverageMetric::new(2, 3)));
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.totals.functions, Some(CoverageMetric::new(2, 3)));
        assert_eq!(report.totals.branches, Some(CoverageMetric::new(2, 3)));
    }

    #[test]
    fn cobertura_xml_parses_coverlet_and_gcovr_shape() {
        let coverlet = r#"<?xml version="1.0" encoding="utf-8"?>
<coverage line-rate="0.5" branch-rate="0.5" version="1.9">
  <packages>
    <package name="Demo" line-rate="0.5" branch-rate="0.5">
      <classes>
        <class name="Demo.Calc" filename="src/Calc.cs" line-rate="0.5" branch-rate="0.5">
          <methods/>
          <lines>
            <line number="1" hits="1" branch="false"/>
            <line number="2" hits="0" branch="true" condition-coverage="50% (1/2)"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>"#;
        let report = parse_gcovr_xml(coverlet);
        assert!(report.computed, "{report:?}");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "src/Calc.cs");
        assert_eq!(report.files[0].lines, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.files[0].branches, Some(CoverageMetric::new(1, 2)));
        assert_eq!(report.totals.lines, Some(CoverageMetric::new(1, 2)));
    }

    #[test]
    fn missing_report_file_is_explicit_uncomputed() {
        let dir =
            std::env::temp_dir().join(format!("coding-coverage-missing-{}", std::process::id()));
        let report = read_profile_report(Profile::Python, &dir, JsManager::Bun, CBuild::Cmake);
        assert!(!report.computed);
        assert!(report.error.is_some());
    }

    #[test]
    fn file_list_is_bounded_and_totals_describe_every_file() {
        let mut files = Vec::new();
        for index in 0..(MAX_COVERAGE_FILES + 5) {
            files.push(FileCoverage {
                path: format!("src/file{index}.rs"),
                lines: Some(CoverageMetric::new(1, 2)),
                functions: None,
                branches: None,
                line_hits: None,
            });
        }
        let report = build_report(true, None, files, None);
        assert_eq!(report.files.len(), MAX_COVERAGE_FILES);
        assert!(report.files_clipped);
        assert_eq!(
            report.totals.lines,
            Some(CoverageMetric::new(
                (MAX_COVERAGE_FILES as u64) + 5,
                ((MAX_COVERAGE_FILES as u64) + 5) * 2
            ))
        );
    }

    #[test]
    fn merge_coverage_keeps_multiple_sources_and_failure_reasons() {
        let one = parse_go_coverprofile("mode: set\na.go:1.1,1.5 1 1\n");
        let two = CoverageReport::uncomputed("no report");
        let merged = merge_coverage(vec![
            (Some("api".to_owned()), one),
            (Some("web".to_owned()), two),
        ]);
        assert!(!merged.computed);
        assert_eq!(merged.files.len(), 1);
        assert_eq!(merged.files[0].path, "api/a.go");
        assert!(
            merged
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("no report")
        );
    }
}
