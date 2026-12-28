//! Deterministic in-process workspace scanning, grading, hotspots and recommendations.
//!
//! Everything runs over the in-memory workspace [`Tree`] with the compiled-in rule catalog; no
//! external scanner binary, network call or database is invoked by the scan itself. Checks whose
//! scanner/engine is not available in this environment (dependency vulnerability advisory lookup)
//! are reported as degraded/unavailable with a reason, and grading fails closed: a degraded scan
//! can never receive a clean security grade.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::deps;
use super::rules::{self, ALL_GROUPS, RuleGroup, ScanFinding, Severity, language_for_path};
use crate::workspace::{PathFilter, Tree, is_binary, validate_path};
use crate::workspace_store::FileMeta;

/// Schema identifier of a scan result.
pub const SCAN_SCHEMA: &str = "coding.security_scan/1";
/// Schema identifier of an aggregated report.
pub const REPORT_SCHEMA: &str = "coding.security_report/1";
/// Default files examined by a full scan.
pub const DEFAULT_SCAN_MAX_FILES: usize = 2_000;
/// Default files examined by a quick scan.
pub const QUICK_SCAN_MAX_FILES: usize = 100;
/// Request-side maximum for `max_files`.
pub const MAX_REQUEST_MAX_FILES: u32 = 10_000;
/// Hard internal file cap.
pub const HARD_MAX_SCAN_FILES: usize = 5_000;
/// Largest single file the rule scanner reads.
pub const MAX_SCAN_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Largest total text bytes one scan reads.
pub const MAX_SCAN_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Most hotspots or recommendations returned.
const MAX_HOTSPOTS: usize = 10;
const MAX_RECOMMENDATIONS: usize = 25;

/// How a scan is bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanType {
    /// Full rule scan (optionally including the dependency check).
    #[default]
    Full,
    /// Bounded high/critical-only rule scan, no dependency check.
    Quick,
    /// Scan only requested `file_paths`.
    Targeted,
}

impl ScanType {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Quick => "quick",
            Self::Targeted => "targeted",
        }
    }
}

/// Options that bound one scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Scan shape.
    pub scan_type: ScanType,
    /// Run the dependency check (inventory + honest degraded advisory lookup).
    pub include_dependencies: bool,
    /// Keep only these severities when set.
    pub severity_filter: Option<Vec<Severity>>,
    /// Keep low-confidence rules.
    pub include_low_confidence: bool,
    /// Maximum text files examined.
    pub max_files: usize,
    /// Restrict to these workspace paths when non-empty.
    pub file_paths: Option<Vec<String>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            scan_type: ScanType::Full,
            include_dependencies: true,
            severity_filter: None,
            include_low_confidence: true,
            max_files: DEFAULT_SCAN_MAX_FILES,
            file_paths: None,
        }
    }
}

/// Status of one scan check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check ran to completion.
    Completed,
    /// The check ran partially; see `reason`.
    Degraded,
    /// The check could not run; see `reason`.
    Unavailable,
}

impl CheckStatus {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One check's summary in a scan result.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanCheck {
    /// Check name (`patterns`, `secrets`, `iac`, `dependencies`).
    pub name: String,
    /// Engine(s) that ran or were unavailable.
    pub engine: String,
    /// Outcome status.
    pub status: CheckStatus,
    /// Whether the check is required for complete coverage of the requested scan type.
    pub required: bool,
    /// Files or manifests examined by the check.
    pub files_examined: u64,
    /// Findings contributed by the check.
    pub findings_count: u64,
    /// Why the check is degraded/unavailable or not applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One hotspot (file with findings, ranked by weighted severity).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanHotspot {
    /// Workspace-relative path.
    pub path: String,
    /// Number of findings in this file.
    pub finding_count: u64,
    /// Sum of severity weights.
    pub weighted_score: u32,
    /// Highest severity in this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    /// Top rule ids in this file (bounded).
    pub top_rules: Vec<String>,
}

/// One recommendation derived from real findings or degraded checks.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanRecommendation {
    /// Rule or check id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Short title.
    pub title: String,
    /// Severity of the finding class when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Remediation text.
    pub recommendation: String,
    /// CWE id when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// Affected paths (bounded).
    pub affected_paths: Vec<String>,
}

/// Result of a scan over one workspace tree.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // reason: independent scan flags are part of the wire contract.
pub struct ScanResult {
    /// Schema identifier.
    pub schema: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Scan shape.
    pub scan_type: ScanType,
    /// RFC 3339 UTC timestamp.
    pub scan_timestamp: String,
    /// Wall time in milliseconds.
    pub scan_duration_ms: u64,
    /// `success` or `degraded`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// Text files scanned.
    pub files_scanned: u64,
    /// Files skipped (binary, symlink, too large or missing requested path).
    pub files_skipped: u64,
    /// Text bytes scanned.
    pub bytes_scanned: u64,
    /// True when a cap cut the scan short.
    pub truncated: bool,
    /// Number of findings carried in `findings`.
    pub total_findings: usize,
    /// Critical findings.
    pub critical_count: u32,
    /// High findings.
    pub high_count: u32,
    /// Medium findings.
    pub medium_count: u32,
    /// Low findings.
    pub low_count: u32,
    /// Info findings.
    pub info_count: u32,
    /// Overall risk score 0..=100.
    pub overall_risk_score: u32,
    /// Fail-closed grade A-F (degraded coverage can never be A/B/C).
    pub security_grade: String,
    /// Severity-only grade A-F.
    pub finding_grade: String,
    /// True only when every required check completed without truncation.
    pub coverage_complete: bool,
    /// True when any required check was degraded/unavailable or coverage was truncated.
    pub scan_degraded: bool,
    /// Reasons the scan is degraded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Per-check summaries.
    pub checks: Vec<ScanCheck>,
    /// Bounded findings.
    pub findings: Vec<ScanFinding>,
    /// Findings dropped or downgraded by false-positive filters, by reason.
    #[serde(default)]
    pub suppressed: BTreeMap<String, u32>,
    /// True when the finding list was cut at the cap.
    pub findings_truncated: bool,
    /// Top files by weighted findings.
    pub hotspots: Vec<ScanHotspot>,
    /// Recommendations from findings and degraded checks.
    pub recommendations: Vec<ScanRecommendation>,
    /// What the scan does not prove.
    pub does_not_prove: Vec<String>,
}

/// Outcome of running rules over a tree or file subset.
#[derive(Debug, Clone, Default)]
pub struct RuleScanOutcome {
    /// Findings.
    pub findings: Vec<ScanFinding>,
    /// Text files scanned.
    pub files_scanned: u64,
    /// Files skipped.
    pub files_skipped: u64,
    /// Bytes scanned.
    pub bytes_scanned: u64,
    /// True when a cap cut the scan short.
    pub truncated: bool,
    /// Degradation reasons recorded during selection/scanning.
    pub degraded_reasons: Vec<String>,
    /// Counts of detected languages among scanned files.
    pub language_counts: BTreeMap<String, u64>,
    /// Findings dropped or downgraded by false-positive filters, by reason.
    pub suppressed: BTreeMap<String, u32>,
}

struct SelectedFile<'a> {
    path: String,
    text: &'a str,
    language: Option<&'static str>,
}

fn push_reason(reasons: &mut Vec<String>, reason: String) {
    if !reasons.iter().any(|existing| existing == &reason) {
        reasons.push(reason);
    }
}

#[allow(clippy::too_many_lines)] // reason: one bounded selection loop with explicit degradation reasons.
fn select_files<'a>(
    tree: &'a Tree,
    file_paths: Option<&[String]>,
    max_files: usize,
    language_filter: Option<&str>,
    outcome: &mut RuleScanOutcome,
) -> Vec<SelectedFile<'a>> {
    let max_files = max_files.clamp(1, HARD_MAX_SCAN_FILES);
    let mut selected = Vec::new();
    let mut total_bytes: usize = 0;
    let filter = match PathFilter::new(None, &[], &[]) {
        Ok(filter) => Some(filter),
        Err(error) => {
            push_reason(
                &mut outcome.degraded_reasons,
                format!("default path filter could not be built: {error}"),
            );
            None
        }
    };
    let push_text = |path: &str,
                     file: &'a crate::workspace::TreeFile,
                     selected: &mut Vec<SelectedFile<'a>>,
                     outcome: &mut RuleScanOutcome,
                     total_bytes: &mut usize|
     -> bool {
        if file.symlink {
            outcome.files_skipped += 1;
            return true;
        }
        let language = language_for_path(path);
        if let Some(wanted) = language_filter
            && language != Some(wanted)
        {
            outcome.files_skipped += 1;
            return true;
        }
        if is_binary(&file.data) {
            outcome.files_skipped += 1;
            return true;
        }
        if file.data.len() > MAX_SCAN_FILE_BYTES {
            outcome.files_skipped += 1;
            outcome.truncated = true;
            push_reason(
                &mut outcome.degraded_reasons,
                format!(
                    "{path} exceeds the {MAX_SCAN_FILE_BYTES}-byte per-file scan cap and was skipped"
                ),
            );
            return true;
        }
        if total_bytes.saturating_add(file.data.len()) > MAX_SCAN_TOTAL_BYTES {
            outcome.truncated = true;
            push_reason(
                &mut outcome.degraded_reasons,
                format!(
                    "scan stopped at the {MAX_SCAN_TOTAL_BYTES}-byte total scan cap; remaining files were not read"
                ),
            );
            return false;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            outcome.files_skipped += 1;
            return true;
        };
        *total_bytes = total_bytes.saturating_add(text.len());
        selected.push(SelectedFile {
            path: path.to_owned(),
            text,
            language,
        });
        true
    };

    match file_paths {
        Some(paths) if !paths.is_empty() => {
            let mut seen = BTreeSet::new();
            for path in paths {
                if selected.len() >= max_files {
                    outcome.truncated = true;
                    push_reason(
                        &mut outcome.degraded_reasons,
                        format!(
                            "scan stopped at the {max_files}-file limit; remaining requested paths were not read"
                        ),
                    );
                    break;
                }
                if !seen.insert(path.as_str()) {
                    continue;
                }
                if let Err(error) = validate_path(path) {
                    outcome.files_skipped += 1;
                    outcome.truncated = true;
                    push_reason(
                        &mut outcome.degraded_reasons,
                        format!("requested path {path:?} is invalid: {error}"),
                    );
                    continue;
                }
                let Some(file) = tree.get(path) else {
                    outcome.files_skipped += 1;
                    outcome.truncated = true;
                    push_reason(
                        &mut outcome.degraded_reasons,
                        format!("requested path {path:?} is not in the workspace and was not read"),
                    );
                    continue;
                };
                let _ = push_text(path, file, &mut selected, outcome, &mut total_bytes);
            }
        }
        _ => {
            for (path, file) in tree {
                if selected.len() >= max_files {
                    outcome.truncated = true;
                    push_reason(
                        &mut outcome.degraded_reasons,
                        format!(
                            "scan stopped at the {max_files}-file limit; more workspace files were not examined"
                        ),
                    );
                    break;
                }
                if let Some(filter) = &filter
                    && !filter.matches(path)
                {
                    continue;
                }
                if !push_text(path, file, &mut selected, outcome, &mut total_bytes) {
                    break;
                }
            }
        }
    }
    selected
}

/// The paths whose contents [`scan_rules`] reads, decided from metadata.
///
/// `files` must be in path order. Mirrors the selection above: binary files, symlinks and other
/// languages are skipped without their contents, and nothing is read past the file or byte cap.
/// The file that crosses a cap is included, because the scan needs its size to report the cap.
#[must_use]
pub fn scan_reads(
    files: &[FileMeta],
    file_paths: Option<&[String]>,
    max_files: usize,
    language_filter: Option<&str>,
) -> BTreeSet<String> {
    if let Some(paths) = file_paths
        && !paths.is_empty()
    {
        return paths.iter().cloned().collect();
    }
    let max_files = max_files.clamp(1, HARD_MAX_SCAN_FILES);
    let filter = PathFilter::new(None, &[], &[]).ok();
    let mut reads = BTreeSet::new();
    let mut selected = 0usize;
    let mut total_bytes = 0usize;
    for file in files {
        if selected >= max_files {
            break;
        }
        if file.binary
            || file.is_symlink()
            || filter
                .as_ref()
                .is_some_and(|filter| !filter.matches(&file.path))
            || (language_filter.is_some() && language_for_path(&file.path) != language_filter)
        {
            continue;
        }
        reads.insert(file.path.clone());
        let size = usize::try_from(file.size).unwrap_or(0);
        if size > MAX_SCAN_FILE_BYTES {
            continue;
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_SCAN_TOTAL_BYTES {
            break;
        }
        selected += 1;
    }
    reads
}

/// The paths whose contents [`run_scan`] reads for `options`, decided from metadata.
#[must_use]
pub fn run_scan_reads(files: &[FileMeta], options: &ScanOptions) -> BTreeSet<String> {
    let mut reads = scan_reads(
        files,
        options.file_paths.as_deref(),
        options.max_files,
        None,
    );
    if options.include_dependencies && options.scan_type != ScanType::Quick {
        reads.extend(
            files
                .iter()
                .filter(|file| deps::may_read_dependency_file(&file.path))
                .map(|file| file.path.clone()),
        );
    }
    reads
}

/// Run the compiled-in rule catalog over a workspace tree (or requested paths).
///
/// Bounded by [`HARD_MAX_SCAN_FILES`], [`MAX_SCAN_FILE_BYTES`], [`MAX_SCAN_TOTAL_BYTES`] and the
/// finding cap. Truncation and skipped files are reported in the outcome so callers can mark the
/// result degraded.
#[allow(clippy::too_many_arguments)] // reason: explicit bounded scan parameters mirror the request.
#[must_use]
pub fn scan_rules(
    tree: &Tree,
    file_paths: Option<&[String]>,
    max_files: usize,
    severity_filter: Option<&[Severity]>,
    include_low_confidence: bool,
    language_filter: Option<&str>,
) -> RuleScanOutcome {
    let mut outcome = RuleScanOutcome::default();
    let selected = select_files(tree, file_paths, max_files, language_filter, &mut outcome);
    for file in selected {
        if outcome.findings.len() >= rules::MAX_FINDINGS {
            outcome.truncated = true;
            push_reason(
                &mut outcome.degraded_reasons,
                format!(
                    "finding cap reached ({} findings); remaining matches were not recorded",
                    rules::MAX_FINDINGS
                ),
            );
            break;
        }
        let remaining = rules::MAX_FINDINGS.saturating_sub(outcome.findings.len());
        let scanned = rules::scan_text(
            &file.path,
            file.text,
            file.language,
            ALL_GROUPS,
            severity_filter,
            include_low_confidence,
            remaining,
        );
        outcome.files_scanned += 1;
        outcome.bytes_scanned = outcome
            .bytes_scanned
            .saturating_add(u64::try_from(file.text.len()).unwrap_or(u64::MAX));
        let key = file.language.unwrap_or("unknown").to_owned();
        *outcome.language_counts.entry(key).or_insert(0) += 1;
        if scanned.truncated {
            outcome.truncated = true;
            push_reason(
                &mut outcome.degraded_reasons,
                format!(
                    "finding cap reached while scanning {}; coverage of that file is incomplete",
                    file.path
                ),
            );
        }
        for (reason, count) in scanned.suppressed {
            let entry = outcome.suppressed.entry(reason).or_insert(0);
            *entry = entry.saturating_add(count);
        }
        for reason in scanned.degraded_reasons {
            push_reason(&mut outcome.degraded_reasons, reason);
        }
        outcome.findings.extend(scanned.findings);
    }
    outcome
}

/// Risk score 0..=100 from severity weights.
#[must_use]
pub fn risk_score(findings: &[ScanFinding]) -> u32 {
    let total: u32 = findings
        .iter()
        .map(|finding| finding.severity.weight())
        .sum();
    total.min(100)
}

/// Risk level for a score: `low` (<30), `medium` (<70), else `high`.
#[must_use]
pub fn risk_level(score: u32) -> &'static str {
    if score < 30 {
        "low"
    } else if score < 70 {
        "medium"
    } else {
        "high"
    }
}

/// Severity-only grade: any critical is F, high is D, medium is C, low/info is B, none is A.
#[must_use]
pub fn finding_grade(findings: &[ScanFinding]) -> &'static str {
    let mut highest = None;
    for finding in findings {
        if highest.is_none_or(|current: Severity| finding.severity > current) {
            highest = Some(finding.severity);
        }
    }
    match highest {
        Some(Severity::Critical) => "F",
        Some(Severity::High) => "D",
        Some(Severity::Medium) => "C",
        Some(Severity::Low | Severity::Info) => "B",
        None => "A",
    }
}

fn grade_rank(grade: &str) -> u8 {
    match grade {
        "A" => 0,
        "B" => 1,
        "C" => 2,
        "D" => 3,
        _ => 4,
    }
}

fn grade_letter(rank: u8) -> &'static str {
    match rank {
        0 => "A",
        1 => "B",
        2 => "C",
        3 => "D",
        _ => "F",
    }
}

/// Fail-closed security grade: a degraded scan is capped at D even with no findings.
#[must_use]
pub fn security_grade(finding_grade: &str, degraded: bool) -> String {
    let mut rank = grade_rank(finding_grade);
    if degraded {
        rank = rank.max(3);
    }
    grade_letter(rank).to_owned()
}

type HotspotAccumulator = (u64, u32, Option<Severity>, BTreeSet<(u8, String)>);

/// Build hotspots from findings.
#[must_use]
pub fn hotspots(findings: &[ScanFinding]) -> Vec<ScanHotspot> {
    let mut per_path: BTreeMap<&str, HotspotAccumulator> = BTreeMap::new();
    for finding in findings {
        let entry = per_path
            .entry(finding.path.as_str())
            .or_insert_with(|| (0, 0, None, BTreeSet::new()));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(finding.severity.weight());
        if entry.2.is_none_or(|current| finding.severity > current) {
            entry.2 = Some(finding.severity);
        }
        let rank = match finding.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        };
        entry.3.insert((rank, finding.rule_id.clone()));
    }
    let mut ranked: Vec<ScanHotspot> = per_path
        .into_iter()
        .map(|(path, (count, score, max_severity, rules))| ScanHotspot {
            path: path.to_owned(),
            finding_count: count,
            weighted_score: score,
            max_severity,
            top_rules: rules
                .into_iter()
                .take(3)
                .map(|(_, rule_id)| rule_id)
                .collect(),
        })
        .collect();
    ranked.sort_by(|left, right| {
        right
            .weighted_score
            .cmp(&left.weighted_score)
            .then_with(|| right.finding_count.cmp(&left.finding_count))
            .then_with(|| left.path.cmp(&right.path))
    });
    ranked.truncate(MAX_HOTSPOTS);
    ranked
}

/// Build recommendations from findings and degraded checks.
#[must_use]
pub fn recommendations(
    findings: &[ScanFinding],
    checks: &[ScanCheck],
    degraded_reasons: &[String],
) -> Vec<ScanRecommendation> {
    let mut by_rule: BTreeMap<&str, Vec<&ScanFinding>> = BTreeMap::new();
    for finding in findings {
        by_rule
            .entry(finding.rule_id.as_str())
            .or_default()
            .push(finding);
    }
    let mut classes: Vec<(Severity, &str, Vec<&ScanFinding>)> = by_rule
        .into_iter()
        .map(|(rule_id, items)| {
            let severity = items
                .iter()
                .map(|item| item.severity)
                .max()
                .unwrap_or(Severity::Info);
            (severity, rule_id, items)
        })
        .collect();
    classes.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.2.len().cmp(&left.2.len()))
            .then_with(|| left.1.cmp(right.1))
    });
    let mut out = Vec::new();
    for (severity, rule_id, items) in classes.into_iter().take(MAX_RECOMMENDATIONS) {
        let Some(first) = items.first() else { continue };
        let mut paths: Vec<String> = items
            .iter()
            .map(|item| item.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        paths.truncate(5);
        out.push(ScanRecommendation {
            rule_id: Some(rule_id.to_owned()),
            title: first.name.clone(),
            severity: Some(severity),
            recommendation: first.remediation.clone(),
            cwe: Some(first.cwe.clone()),
            affected_paths: paths,
        });
    }
    for check in checks {
        if check.status == CheckStatus::Completed {
            continue;
        }
        let Some(reason) = &check.reason else {
            continue;
        };
        if out.len() >= MAX_RECOMMENDATIONS {
            break;
        }
        out.push(ScanRecommendation {
            rule_id: Some(format!("scanner:{}", check.name)),
            title: format!("Restore complete coverage for the {} check", check.name),
            severity: None,
            recommendation: reason.clone(),
            cwe: None,
            affected_paths: Vec::new(),
        });
    }
    if degraded_reasons.is_empty() {
        return out;
    }
    if out.len() < MAX_RECOMMENDATIONS {
        out.push(ScanRecommendation {
            rule_id: Some("scanner:coverage".to_owned()),
            title: "Treat this degraded result as partial coverage".to_owned(),
            severity: None,
            recommendation: "Do not treat a degraded or truncated scan as clean; rerun with the named scanner or limit restored."
                .to_owned(),
            cwe: None,
            affected_paths: Vec::new(),
        });
    }
    out
}

fn base_does_not_prove(scan_type: ScanType, include_dependencies: bool) -> Vec<String> {
    let mut items = vec![
        "A rule scan reports deterministic pattern matches; it does not prove the scanned code is free of vulnerabilities."
            .to_owned(),
        "Regex rules perform no data-flow, type-flow or exploitability analysis and can produce false positives and false negatives."
            .to_owned(),
        "Secret findings redact the matched value; redaction of nearby context is not verified automatically."
            .to_owned(),
    ];
    if scan_type == ScanType::Quick {
        items.push(
            "Quick mode reports only critical/high findings above low-confidence and does not check dependencies; a clean quick scan does not cover medium/low issues or CVEs."
                .to_owned(),
        );
    }
    if !include_dependencies {
        items.push(
            "Dependency vulnerability checking was not requested, so this scan does not cover dependency advisories."
                .to_owned(),
        );
    }
    items
}

/// Run a bounded deterministic scan over a workspace tree and return the graded result.
#[allow(clippy::too_many_lines)] // reason: one assembly path from scan checks to graded result.
#[must_use]
pub fn run_scan(tree: &Tree, options: &ScanOptions, workspace_id: &str) -> ScanResult {
    let started = Instant::now();
    let scan_timestamp = now_rfc3339();
    let mut effective = options.clone();
    if effective.scan_type == ScanType::Quick {
        effective.include_dependencies = false;
        effective.severity_filter = Some(vec![Severity::Critical, Severity::High]);
        effective.include_low_confidence = false;
    }

    let outcome = scan_rules(
        tree,
        effective.file_paths.as_deref(),
        effective.max_files,
        effective.severity_filter.as_deref(),
        effective.include_low_confidence,
        None,
    );

    let patterns_findings: u64 = outcome
        .findings
        .iter()
        .filter(|finding| finding.group == RuleGroup::Patterns.as_str())
        .count()
        .try_into()
        .unwrap_or(u64::MAX);
    let secrets_findings: u64 = outcome
        .findings
        .iter()
        .filter(|finding| finding.group == RuleGroup::Secrets.as_str())
        .count()
        .try_into()
        .unwrap_or(u64::MAX);
    let iac_findings: u64 = outcome
        .findings
        .iter()
        .filter(|finding| finding.group == RuleGroup::Iac.as_str())
        .count()
        .try_into()
        .unwrap_or(u64::MAX);
    let iac_files: u64 = ["yaml", "dockerfile", "terraform"]
        .iter()
        .filter_map(|language| outcome.language_counts.get(*language))
        .sum();

    let truncation_reason = if outcome.truncated {
        Some(
            "scan coverage was truncated by a file, byte or finding cap; results are partial"
                .to_owned(),
        )
    } else {
        None
    };
    let mut checks = Vec::new();
    for (name, count, files, extra_reason) in [
        (
            "patterns",
            patterns_findings,
            outcome.files_scanned.saturating_sub(iac_files),
            None,
        ),
        ("secrets", secrets_findings, outcome.files_scanned, None),
        (
            "iac",
            iac_findings,
            iac_files,
            (iac_files == 0).then(|| {
                "no IaC files detected (Dockerfile, Kubernetes/Terraform YAML)".to_owned()
            }),
        ),
    ] {
        let degraded = outcome.truncated;
        let reason = truncation_reason.clone().or(extra_reason);
        checks.push(ScanCheck {
            name: name.to_owned(),
            engine: "in-process-regex".to_owned(),
            status: if degraded {
                CheckStatus::Degraded
            } else {
                CheckStatus::Completed
            },
            required: true,
            files_examined: files,
            findings_count: count,
            reason,
        });
    }

    let mut degraded_reasons: Vec<String> = Vec::new();
    for reason in &outcome.degraded_reasons {
        push_reason(&mut degraded_reasons, reason.clone());
    }
    if let Some(reason) = truncation_reason {
        push_reason(&mut degraded_reasons, reason);
    }

    if effective.include_dependencies {
        let inventory = deps::inventory(tree, workspace_id, &scan_timestamp);
        for reason in &inventory.degraded_reasons {
            push_reason(&mut degraded_reasons, reason.clone());
        }
        if inventory.sources.is_empty() {
            checks.push(ScanCheck {
                name: "dependencies".to_owned(),
                engine: "in-process-manifest-inventory".to_owned(),
                status: CheckStatus::Completed,
                required: true,
                files_examined: 0,
                findings_count: 0,
                reason: Some("no dependency manifests or lockfiles detected".to_owned()),
            });
        } else {
            let sources_preview = inventory
                .sources
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let reason = format!(
                "vulnerability advisory lookup is unavailable in this environment; {} manifest(s) \
                 with {} inventoried package(s) ({sources_preview}) were not checked against \
                 advisories — dependency vulnerability status is UNKNOWN, not clean",
                inventory.sources.len(),
                inventory.package_count
            );
            push_reason(&mut degraded_reasons, reason.clone());
            checks.push(ScanCheck {
                name: "dependencies".to_owned(),
                engine: "in-process-manifest-inventory; advisory lookup unavailable".to_owned(),
                status: CheckStatus::Degraded,
                required: true,
                files_examined: u64::try_from(inventory.sources.len()).unwrap_or(u64::MAX),
                findings_count: 0,
                reason: Some(reason),
            });
        }
    }

    let degraded = checks
        .iter()
        .any(|check| check.required && check.status != CheckStatus::Completed)
        || outcome.truncated
        || !degraded_reasons.is_empty();
    let suppressed = outcome.suppressed.clone();
    let findings: Vec<ScanFinding> = outcome.findings;
    let findings_truncated = outcome.truncated || findings.len() >= rules::MAX_FINDINGS;
    let counts = |severity: Severity| -> u32 {
        u32::try_from(
            findings
                .iter()
                .filter(|finding| finding.severity == severity)
                .count(),
        )
        .unwrap_or(u32::MAX)
    };
    let critical_count = counts(Severity::Critical);
    let high_count = counts(Severity::High);
    let medium_count = counts(Severity::Medium);
    let low_count = counts(Severity::Low);
    let info_count = counts(Severity::Info);
    let score = risk_score(&findings);
    let finding_grade = finding_grade(&findings).to_owned();
    let security_grade = security_grade(&finding_grade, degraded);
    let hotspots = hotspots(&findings);
    let recommendations = recommendations(&findings, &checks, &degraded_reasons);
    let status = if degraded { "degraded" } else { "success" }.to_owned();
    let message = if degraded {
        format!(
            "scan degraded: {} finding(s) across {} file(s) scanned; partial coverage ({}); \
             never treat a degraded scan as clean",
            findings.len(),
            outcome.files_scanned,
            degraded_reasons
                .first()
                .map_or("see checks", String::as_str)
        )
    } else {
        format!(
            "scan complete: {} finding(s) across {} file(s) scanned; a clean rule scan does not \
             prove the code is safe",
            findings.len(),
            outcome.files_scanned
        )
    };
    let mut does_not_prove =
        base_does_not_prove(effective.scan_type, effective.include_dependencies);
    if degraded {
        does_not_prove.push(
            "This scan is degraded (partial coverage); it must never be reported as a pass."
                .to_owned(),
        );
    }
    ScanResult {
        schema: SCAN_SCHEMA.to_owned(),
        workspace_id: workspace_id.to_owned(),
        scan_type: effective.scan_type,
        scan_timestamp,
        scan_duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        status,
        message,
        files_scanned: outcome.files_scanned,
        files_skipped: outcome.files_skipped,
        bytes_scanned: outcome.bytes_scanned,
        truncated: outcome.truncated,
        total_findings: findings.len(),
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        overall_risk_score: score,
        security_grade,
        finding_grade,
        coverage_complete: !degraded,
        scan_degraded: degraded,
        degraded_reasons,
        checks,
        findings,
        suppressed,
        findings_truncated,
        hotspots,
        recommendations,
        does_not_prove,
    }
}

/// Format the current UTC time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without a date crate.
#[must_use]
pub fn now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rem = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        tree
    }

    #[test]
    fn grades_fail_closed_when_degraded() {
        assert_eq!(finding_grade(&[]), "A");
        assert_eq!(security_grade("A", false), "A");
        assert_eq!(security_grade("A", true), "D");
        assert_eq!(security_grade("B", true), "D");
        assert_eq!(security_grade("F", true), "F");
    }

    #[test]
    fn quick_scan_filters_high_and_critical_and_skips_dependencies() {
        let tree = tree(&[
            (
                "app.py",
                "os.system('ls')\nhashlib.md5(x)\npassword = \"supersecret123\"\n",
            ),
            (
                "Cargo.toml",
                "[package]\nname = \"x\"\n[dependencies]\nserde = \"1\"\n",
            ),
        ]);
        let options = ScanOptions {
            scan_type: ScanType::Quick,
            max_files: QUICK_SCAN_MAX_FILES,
            ..ScanOptions::default()
        };
        let result = run_scan(&tree, &options, "ws-quick");
        assert_eq!(result.scan_type, ScanType::Quick);
        assert!(!result.scan_degraded, "{:?}", result.degraded_reasons);
        assert_eq!(result.status, "success");
        assert!(result.findings.iter().all(|f| f.severity >= Severity::High));
        assert!(
            result
                .checks
                .iter()
                .all(|check| check.name != "dependencies")
        );
        assert!(
            result
                .does_not_prove
                .iter()
                .any(|line| line.contains("Quick mode"))
        );
        assert_ne!(result.findings.len(), 0);
    }

    #[test]
    fn full_scan_degrades_on_unavailable_dependency_vulnerability_scanner() {
        let tree = tree(&[
            ("app.py", "ak = \"AKIAIOSFODNN7EXAMPLE\"\n"),
            (
                "Cargo.toml",
                "[package]\nname = \"x\"\n[dependencies]\nserde = \"1\"\n",
            ),
        ]);
        let result = run_scan(&tree, &ScanOptions::default(), "ws-full");
        assert!(result.scan_degraded);
        assert_eq!(result.status, "degraded");
        assert!(!result.coverage_complete);
        let deps = result
            .checks
            .iter()
            .find(|check| check.name == "dependencies")
            .expect("dependencies check");
        assert_eq!(deps.status, CheckStatus::Degraded);
        assert!(deps.reason.as_deref().unwrap_or("").contains("UNKNOWN"));
        // High finding + degraded coverage caps the grade rather than showing a clean grade.
        assert_eq!(result.finding_grade, "D");
        assert_eq!(result.security_grade, "D");
        assert_ne!(result.findings.len(), 0);
        assert!(!result.hotspots.is_empty());
        assert!(
            result
                .recommendations
                .iter()
                .any(|rec| rec.cwe.as_deref() == Some("CWE-798"))
        );
    }

    #[test]
    fn scan_without_manifests_reports_completed_dependency_check() {
        let tree = tree(&[(
            "src/lib.rs",
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )]);
        let result = run_scan(&tree, &ScanOptions::default(), "ws-clean");
        assert!(!result.scan_degraded, "{:?}", result.degraded_reasons);
        assert_eq!(result.status, "success");
        let deps = result
            .checks
            .iter()
            .find(|check| check.name == "dependencies")
            .expect("dependencies check");
        assert_eq!(deps.status, CheckStatus::Completed);
    }

    #[test]
    fn truncation_degrades_the_scan() {
        let tree = tree(&[
            ("a.py", "eval(x)\n"),
            ("b.py", "eval(y)\n"),
            ("c.py", "eval(z)\n"),
        ]);
        let options = ScanOptions {
            include_dependencies: false,
            max_files: 1,
            ..ScanOptions::default()
        };
        let result = run_scan(&tree, &options, "ws-trunc");
        assert!(result.truncated);
        assert!(result.scan_degraded);
        assert_eq!(result.files_scanned, 1);
        assert_eq!(result.security_grade, "D");
    }

    #[test]
    fn hotspots_and_risk_score_rank_by_severity() {
        let tree = tree(&[
            ("a.py", "-----BEGIN RSA PRIVATE KEY-----\n"),
            ("b.py", "hashlib.md5(x)\n"),
        ]);
        let options = ScanOptions {
            include_dependencies: false,
            ..ScanOptions::default()
        };
        let result = run_scan(&tree, &options, "ws-rank");
        assert!(!result.hotspots.is_empty());
        assert_eq!(result.hotspots[0].path, "a.py");
        assert_eq!(result.critical_count, 1);
        assert!(result.overall_risk_score > 0);
        assert_eq!(result.recommendations[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn timestamp_is_rfc3339_utc() {
        let stamp = now_rfc3339();
        assert_eq!(stamp.len(), 20, "{stamp}");
        assert!(stamp.ends_with('Z'));
        assert_eq!(&stamp[4..5], "-");
        assert_eq!(&stamp[10..11], "T");
    }

    #[test]
    fn risk_level_thresholds() {
        assert_eq!(risk_level(0), "low");
        assert_eq!(risk_level(29), "low");
        assert_eq!(risk_level(30), "medium");
        assert_eq!(risk_level(69), "medium");
        assert_eq!(risk_level(70), "high");
        assert_eq!(risk_score(&[]), 0);
    }
}
