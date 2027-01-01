//! Consolidated clean-code report summary (`coding.clean_code/1`).
//!
//! The one canonical clean-code contract, owned here. The worker computes [`Summary`] into the
//! `analyze` job result (`result.clean_code`) from `analysis[]` whenever the run includes at
//! least one clean-code aspect (`duplication`, `design`, `documentation`, `data_architecture`,
//! `tests`). No store, no persistence, no new job kind or route.
//!
//! For each aspect the summary carries:
//!
//! - overall status: `not_run` when the aspect was absent from the run, `degraded` when the
//!   report was incomplete or an inline finding list could not be completed by an artifact,
//!   otherwise `complete`;
//! - true `findings_total` and a `severity_counts` histogram over that full total (never only the
//!   bounded inline list);
//! - headline metrics, the gate verdict and the per-check tri-state status;
//! - bounded inline findings with `file:line` (at most [`MAX_INLINE_FINDINGS`] per aspect);
//! - complete-list artifact pointers (duplication reports and the per-aspect finding-list
//!   artifacts uploaded when a family's inline finding list was truncated).
//!
//! [`schema`] returns the JSON Schema document for this contract; a Rust test keeps the web
//! copy (`web/src/lib/insights/clean-code.v1.schema.json`) identical so both sides validate the
//! same document.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use crate::runner::result::{
    AnalysisReport, DataArchitectureMetrics, DataArchitectureReport, DesignMetrics, DesignReport,
    DocumentationFinding, DocumentationMetrics, DocumentationReport, DuplicationArtifactManifest,
    DuplicationCluster, DuplicationGate, DuplicationReport, DuplicationTruncationReason,
    FamilyCheck, FamilyCheckStatus, FamilyFinding, FamilyReport, FamilyStatus,
    FindingsArtifactManifest, ReportArtifact, TestsGate, TestsMetrics, TestsReport,
};

/// The clean-code summary contract id.
pub const CONTRACT: &str = "coding.clean_code/1";

/// The five clean-code aspect names, in fixed summary order.
pub const ASPECTS: [&str; 5] = [
    "duplication",
    "design",
    "documentation",
    "data_architecture",
    "tests",
];

/// The four aspects whose complete finding list is delivered by a
/// `clean_code_findings_<aspect>` artifact when the inline list is truncated.
pub const FINDINGS_ARTIFACT_KINDS: [&str; 4] = [
    "clean_code_findings_design",
    "clean_code_findings_documentation",
    "clean_code_findings_data_architecture",
    "clean_code_findings_tests",
];

/// Maximum findings carried inline per aspect. Remaining findings are described by
/// [`Aspect::findings_total`], [`Aspect::findings_truncated`] and an artifact pointer.
pub const MAX_INLINE_FINDINGS: usize = 100;

/// Whether `family` names one of the five clean-code aspects.
#[must_use]
pub fn is_clean_code_aspect(family: &str) -> bool {
    ASPECTS.contains(&family)
}

/// The artifact kind for one clean-code aspect's complete finding list, when it has one.
#[must_use]
pub fn findings_artifact_kind(aspect: &str) -> Option<&'static str> {
    match aspect {
        "design" => Some("clean_code_findings_design"),
        "documentation" => Some("clean_code_findings_documentation"),
        "data_architecture" => Some("clean_code_findings_data_architecture"),
        "tests" => Some("clean_code_findings_tests"),
        _ => None,
    }
}

/// Consolidated clean-code summary derived from an analyze job's `analysis[]`.
///
/// Complete only when all five aspects were present in the run's families and every aspect is
/// complete. Nothing here is stored separately: the summary is computed into the job result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Contract id (`coding.clean_code/1`).
    pub contract: &'static str,
    /// True only when all five aspects were present in the run's families and complete.
    pub complete: bool,
    /// One entry per clean-code aspect, in [`ASPECTS`] order.
    pub aspects: Vec<Aspect>,
}

/// Overall status of one clean-code aspect in the summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AspectStatus {
    /// The aspect was absent from every source report's `families`.
    NotRun,
    /// The aspect ran but its report is incomplete, truncated or degraded.
    Degraded,
    /// The aspect ran to completion.
    Complete,
}

impl AspectStatus {
    /// Stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Degraded => "degraded",
            Self::Complete => "complete",
        }
    }
}

/// One clean-code aspect in the consolidated summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Aspect {
    /// Aspect name: one of [`ASPECTS`].
    pub aspect: String,
    /// Overall aspect status.
    pub status: AspectStatus,
    /// Why the aspect is `not_run` or `degraded`; absent when complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// True finding total before the inline bound.
    pub findings_total: u64,
    /// Whether the inline `findings` list is shorter than `findings_total`.
    pub findings_truncated: bool,
    /// Finding counts by severity over the full `findings_total`, not the inline list.
    pub severity_counts: BTreeMap<String, u64>,
    /// Headline metrics from the family report, when one was produced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
    /// Gate verdict, for aspects whose family reports a gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
    /// Per-check tri-state status from the family report.
    pub checks: Vec<FamilyCheck>,
    /// Bounded inline findings, each with its file and line.
    pub findings: Vec<Finding>,
    /// Complete-list artifact pointers (duplication reports and finding-list artifacts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactPointer>,
}

impl Aspect {
    /// Whether the aspect ran to completion.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.status, AspectStatus::Complete)
    }

    /// The first complete-list artifact pointer, if any.
    #[must_use]
    pub fn artifact(&self) -> Option<&ArtifactPointer> {
        self.artifacts.first()
    }
}

/// Headline metrics for one aspect, typed per family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Metrics {
    /// Duplication headline counters and ratios.
    Duplication(DuplicationMetrics),
    /// Design family metrics.
    Design(DesignMetrics),
    /// Documentation family metrics.
    Documentation(DocumentationMetrics),
    /// Data-architecture family metrics.
    DataArchitecture(DataArchitectureMetrics),
    /// Tests family metrics.
    Tests(TestsMetrics),
}

/// Headline duplication metrics in the clean-code summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DuplicationMetrics {
    /// Source files analyzed.
    pub files: u64,
    /// Lines of code across the analyzed files.
    pub loc: u64,
    /// True number of duplication clusters produced (before delivery retention).
    pub clusters: usize,
    /// Clusters retained for the report/artifact.
    pub clusters_retained: usize,
    /// Inline clusters returned in the duplication report.
    pub items_returned: usize,
    /// Clusters omitted from the inline list.
    pub items_omitted: usize,
    /// Union of duplicated line spans across retained clusters.
    pub duplicated_lines: u64,
    /// `duplicated_lines / loc_parsed` (or `loc` when `loc_parsed` is 0) in basis points.
    pub ratio_bp: u16,
    /// Removable duplicated lines.
    pub removable_lines: u64,
    /// `removable_lines / loc_parsed` (or `loc`) in basis points.
    pub removable_ratio_bp: u16,
    /// Union of exact + normalized duplicated lines.
    pub exact_normalized_duplicated_lines: u64,
    /// `exact_normalized_duplicated_lines / loc_parsed` (or `loc`) in basis points.
    pub exact_normalized_ratio_bp: u16,
    /// Distinct files with at least one retained cluster member.
    pub files_with_duplicates: u64,
    /// Ratio denominator (`units.loc_parsed`), retained for multi-source aggregation.
    pub loc_parsed: u64,
}

/// A normalized family gate verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gate {
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
    /// Whether a failing verdict fails the family check (false = advisory).
    pub enforced: bool,
    /// Why the gate is indeterminate, when stated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Per-metric verdicts, when the family reports them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<GateMetric>,
}

/// One metric inside a normalized family gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateMetric {
    /// Metric id (`exact-normalized-duplicated-lines/v1`, `lines`, `functions`, `branches`, …).
    pub id: String,
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
    /// Observed value in basis points, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_bp: Option<u32>,
    /// Threshold in basis points, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold_bp: Option<u32>,
    /// Whether the metric is advisory and never drives the primary verdict.
    pub advisory: bool,
}

/// One clean-code finding with its file and line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable rule or cluster-kind id.
    pub rule: String,
    /// `error`, `warning` or `low`.
    pub severity: String,
    /// A short human statement.
    pub message: String,
    /// File the finding is in, relative to the tree root.
    pub path: String,
    /// 1-based first line.
    pub start_line: u32,
    /// 1-based last line.
    pub end_line: u32,
    /// `path:start_line`, the wire `file:line` location.
    pub file_line: String,
    /// Bounded evidence snippet, when the family supplies one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// `true` for heuristic findings.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heuristic: bool,
    /// Deterministic fix hint; never a generated patch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Named source for a multi-source job; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl Finding {
    /// The finding's `file:line` location.
    #[must_use]
    pub fn location(&self) -> String {
        format!("{}:{}", self.path, self.start_line)
    }
}

/// A complete-list artifact pointer carried by an aspect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactPointer {
    /// Artifact kind (`duplication_report` or `clean_code_findings_<aspect>`).
    pub kind: String,
    /// Payload format (`coding.duplication/6` or `coding.clean_code/1`).
    pub format: String,
    /// Only `gzip+json`.
    pub encoding: String,
    /// SHA-256 hex of the uncompressed payload.
    pub sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    /// Named source for a multi-source job; absent for a single-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Whether the artifact holds the complete list.
    pub complete: bool,
    /// Duplication clusters in the artifact (`duplication_report` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clusters: Option<usize>,
    /// Duplication locations in the artifact (`duplication_report` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locations: Option<usize>,
    /// Findings in the complete finding list (`clean_code_findings_*` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<u64>,
}

impl ArtifactPointer {
    fn from_duplication(manifest: &DuplicationArtifactManifest, source: Option<&str>) -> Self {
        Self {
            kind: "duplication_report".to_owned(),
            format: manifest.format.clone(),
            encoding: manifest.encoding.clone(),
            sha256: manifest.sha256.clone(),
            compressed_bytes: manifest.compressed_bytes,
            uncompressed_bytes: manifest.uncompressed_bytes,
            source: source.map(str::to_owned),
            complete: manifest.complete,
            clusters: Some(manifest.clusters),
            locations: Some(manifest.locations),
            findings: None,
        }
    }

    fn from_findings(manifest: &FindingsArtifactManifest, source: Option<&str>) -> Self {
        Self {
            kind: manifest.kind.clone(),
            format: manifest.format.clone(),
            encoding: manifest.encoding.clone(),
            sha256: manifest.sha256.clone(),
            compressed_bytes: manifest.compressed_bytes,
            uncompressed_bytes: manifest.uncompressed_bytes,
            source: source.map(str::to_owned),
            complete: manifest.complete,
            clusters: None,
            locations: None,
            findings: Some(manifest.findings),
        }
    }
}

/// The JSON Schema document for `coding.clean_code/1`, owned by this module.
///
/// `web/src/lib/insights/clean-code.v1.schema.json` is the copy the web console validates a job
/// result against; a Rust test asserts both documents are equal.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one declarative schema document is clearer in one place.
pub fn schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "coding.clean_code/1",
        "description": "Canonical consolidated clean-code summary carried in an analyze job result's clean_code field.",
        "type": "object",
        "additionalProperties": false,
        "required": ["contract", "complete", "aspects"],
        "properties": {
            "contract": {"type": "string", "const": CONTRACT},
            "complete": {"type": "boolean"},
            "aspects": {
                "type": "array",
                "minItems": 5,
                "maxItems": 5,
                "items": {"$ref": "#/$defs/aspect"}
            }
        },
        "$defs": {
            "aspect": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "aspect",
                    "status",
                    "findings_total",
                    "findings_truncated",
                    "severity_counts",
                    "checks",
                    "findings"
                ],
                "properties": {
                    "aspect": {"type": "string", "enum": ASPECTS},
                    "status": {"type": "string", "enum": ["not_run", "degraded", "complete"]},
                    "reason": {"type": "string"},
                    "findings_total": {"type": "integer", "minimum": 0},
                    "findings_truncated": {"type": "boolean"},
                    "severity_counts": {
                        "type": "object",
                        "additionalProperties": {"type": "integer", "minimum": 0}
                    },
                    "metrics": {"type": "object"},
                    "gate": {"$ref": "#/$defs/gate"},
                    "checks": {"type": "array", "items": {"$ref": "#/$defs/check"}},
                    "findings": {
                        "type": "array",
                        "maxItems": MAX_INLINE_FINDINGS,
                        "items": {"$ref": "#/$defs/finding"}
                    },
                    "artifacts": {"type": "array", "items": {"$ref": "#/$defs/artifact"}}
                }
            },
            "gate": {
                "type": "object",
                "additionalProperties": false,
                "required": ["verdict", "enforced"],
                "properties": {
                    "verdict": {"type": "string"},
                    "enforced": {"type": "boolean"},
                    "reason": {"type": "string"},
                    "metrics": {"type": "array", "items": {"$ref": "#/$defs/gate_metric"}}
                }
            },
            "gate_metric": {
                "type": "object",
                "additionalProperties": false,
                "required": ["id", "verdict", "advisory"],
                "properties": {
                    "id": {"type": "string"},
                    "verdict": {"type": "string"},
                    "value_bp": {"type": "integer", "minimum": 0, "maximum": 10000},
                    "threshold_bp": {"type": "integer", "minimum": 0, "maximum": 10000},
                    "advisory": {"type": "boolean"}
                }
            },
            "check": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "status"],
                "properties": {
                    "name": {"type": "string"},
                    "status": {"type": "string", "enum": ["computed", "unverified", "not_computed"]},
                    "reason": {"type": "string"}
                }
            },
            "finding": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "rule",
                    "severity",
                    "message",
                    "path",
                    "start_line",
                    "end_line",
                    "file_line"
                ],
                "properties": {
                    "rule": {"type": "string"},
                    "severity": {"type": "string"},
                    "message": {"type": "string"},
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 0},
                    "end_line": {"type": "integer", "minimum": 0},
                    "file_line": {"type": "string"},
                    "evidence": {"type": "string"},
                    "heuristic": {"type": "boolean"},
                    "hint": {"type": "string"},
                    "source": {"type": "string"}
                }
            },
            "artifact": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "kind",
                    "format",
                    "encoding",
                    "sha256",
                    "compressed_bytes",
                    "uncompressed_bytes",
                    "complete"
                ],
                "properties": {
                    "kind": {"type": "string"},
                    "format": {"type": "string"},
                    "encoding": {"type": "string"},
                    "sha256": {"type": "string"},
                    "compressed_bytes": {"type": "integer", "minimum": 0},
                    "uncompressed_bytes": {"type": "integer", "minimum": 0},
                    "source": {"type": "string"},
                    "complete": {"type": "boolean"},
                    "clusters": {"type": "integer", "minimum": 0},
                    "locations": {"type": "integer", "minimum": 0},
                    "findings": {"type": "integer", "minimum": 0}
                }
            }
        }
    })
}

/// Derive the clean-code summary from an analyze job's per-source `analysis[]`.
#[must_use]
pub fn summarise(analysis: &[AnalysisReport]) -> Summary {
    let aspects: Vec<Aspect> = ASPECTS
        .iter()
        .map(|name| summarise_aspect(name, analysis))
        .collect();
    let complete = aspects.iter().all(Aspect::is_complete);
    Summary {
        contract: CONTRACT,
        complete,
        aspects,
    }
}

/// Serde's `skip_serializing_if` for a bool field.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Normalize one severity label for the histogram (`error`, `warning`, `low`, `info`, …).
fn normalize_severity(severity: &str) -> String {
    let severity = severity.trim().to_ascii_lowercase();
    if severity.is_empty() {
        "unknown".to_owned()
    } else {
        severity
    }
}

/// Severity histogram over a finding list.
#[must_use]
pub(crate) fn severity_histogram<'a>(
    severities: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<String, u64> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for severity in severities {
        let key = normalize_severity(severity);
        *counts.entry(key).or_insert(0) += 1;
    }
    counts
}

#[derive(Serialize)]
struct FindingsArtifactPayload<'a> {
    format: &'static str,
    aspect: &'a str,
    findings_total: usize,
    findings: &'a [Finding],
}

/// Build the complete finding-list artifact for an aspect whose inline list was truncated.
///
/// `findings` is the canonical complete list before truncation; the payload is the
/// `coding.clean_code/1` findings document. Returns `None` for an aspect without a findings
/// artifact kind or when serialization fails.
#[must_use]
pub(crate) fn findings_artifact(aspect: &str, findings: &[Finding]) -> Option<ReportArtifact> {
    let kind = findings_artifact_kind(aspect)?;
    let payload = FindingsArtifactPayload {
        format: CONTRACT,
        aspect,
        findings_total: findings.len(),
        findings,
    };
    let bytes = serde_json::to_vec(&payload).ok()?;
    Some(ReportArtifact {
        kind,
        format: CONTRACT,
        engine: None,
        source_key: String::new(),
        bytes,
        clusters: 0,
        locations: 0,
        findings: findings.len(),
        complete: true,
    })
}

#[derive(Default)]
struct Accumulator {
    present: bool,
    degraded: bool,
    truncated: bool,
    reasons: Vec<String>,
    findings_total: u64,
    severity_counts: BTreeMap<String, u64>,
    findings: Vec<Finding>,
    metrics: Option<Metrics>,
    gate: Option<Gate>,
    checks: Vec<FamilyCheck>,
    artifacts: Vec<ArtifactPointer>,
}

impl Accumulator {
    fn push_reason(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !reason.is_empty() && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    fn add_total(&mut self, total: u64) {
        self.findings_total = self.findings_total.saturating_add(total);
    }

    fn add_severity_counts(&mut self, counts: &BTreeMap<String, u64>, total: u64) {
        let mut counted = 0_u64;
        for (severity, count) in counts {
            let key = normalize_severity(severity);
            *self.severity_counts.entry(key).or_insert(0) += count;
            counted = counted.saturating_add(*count);
        }
        if total > counted {
            *self
                .severity_counts
                .entry("unknown".to_owned())
                .or_insert(0) += total - counted;
        }
    }

    fn push_findings(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for finding in findings {
            if self.findings.len() < MAX_INLINE_FINDINGS {
                self.findings.push(finding);
            }
        }
    }
}

fn summarise_aspect(name: &str, analysis: &[AnalysisReport]) -> Aspect {
    let mut acc = Accumulator::default();
    for report in analysis {
        for family in &report.families {
            if family.family == name {
                accumulate_aspect(&mut acc, name, family, report.source.as_deref());
            }
        }
    }
    finalize(name, acc)
}

fn accumulate_aspect(
    acc: &mut Accumulator,
    name: &str,
    family: &FamilyReport,
    source: Option<&str>,
) {
    acc.present = true;
    match family.status {
        FamilyStatus::Ran => {}
        FamilyStatus::Degraded => {
            acc.degraded = true;
            if let Some(reason) = &family.reason {
                acc.push_reason(reason.clone());
            }
        }
        FamilyStatus::Failed | FamilyStatus::Unsupported => {
            acc.degraded = true;
            let reason = family.reason.clone().unwrap_or_else(|| {
                format!(
                    "{name} family status is {}",
                    family_status_label(family.status)
                )
            });
            acc.push_reason(reason);
            return;
        }
    }
    match name {
        "duplication" => accumulate_duplication(acc, family.duplication.as_ref(), source),
        "design" => accumulate_design(acc, family.design.as_ref(), source),
        "documentation" => accumulate_documentation(acc, family.documentation.as_ref(), source),
        "data_architecture" => {
            accumulate_data_architecture(acc, family.data_architecture.as_ref(), source);
        }
        "tests" => accumulate_tests(acc, family.tests.as_ref(), source),
        _ => {}
    }
}

fn family_status_label(status: FamilyStatus) -> &'static str {
    match status {
        FamilyStatus::Ran => "ran",
        FamilyStatus::Degraded => "degraded",
        FamilyStatus::Failed => "failed",
        FamilyStatus::Unsupported => "unsupported",
    }
}

fn accumulate_duplication(
    acc: &mut Accumulator,
    report: Option<&DuplicationReport>,
    source: Option<&str>,
) {
    let Some(report) = report else {
        acc.degraded = true;
        acc.push_reason("duplication family report missing");
        return;
    };
    merge_metrics(
        &mut acc.metrics,
        Metrics::Duplication(duplication_metrics(report)),
    );
    merge_checks(&mut acc.checks, duplication_checks(report));
    if let Some(gate) = &report.gate {
        merge_gate(&mut acc.gate, duplication_gate(gate));
    }
    if let Some(artifact) = &report.artifact {
        acc.artifacts
            .push(ArtifactPointer::from_duplication(artifact, source));
    }
    let total = u64::try_from(report.clusters.max(report.items.len())).unwrap_or(u64::MAX);
    acc.add_total(total);
    let inline = duplication_findings(source, &report.items);
    let counts = if report.severity_counts.is_empty() {
        severity_histogram(inline.iter().map(|finding| finding.severity.as_str()))
    } else {
        report.severity_counts.clone()
    };
    acc.add_severity_counts(&counts, total);
    acc.push_findings(inline);
    acc.truncated |=
        report.truncated || u64::try_from(report.items.len()).unwrap_or(u64::MAX) < total;
    if !report.complete {
        acc.degraded = true;
        let before = acc.reasons.len();
        if !report.coverage.complete {
            acc.push_reason("duplication coverage incomplete");
        }
        if !report.discovery.complete {
            acc.push_reason("duplication discovery incomplete");
        }
        if report
            .artifact
            .as_ref()
            .is_some_and(|artifact| !artifact.complete)
        {
            acc.push_reason("duplication artifact incomplete");
        }
        if report
            .truncation_reasons
            .contains(&DuplicationTruncationReason::ArtifactCap)
        {
            acc.push_reason("duplication artifact upload hit the transport cap");
        }
        if acc.reasons.len() == before {
            acc.push_reason("duplication report incomplete");
        }
    }
}

fn accumulate_design(acc: &mut Accumulator, report: Option<&DesignReport>, source: Option<&str>) {
    let Some(report) = report else {
        acc.degraded = true;
        acc.push_reason("design family report missing");
        return;
    };
    merge_metrics(&mut acc.metrics, Metrics::Design(report.metrics.clone()));
    merge_checks(&mut acc.checks, report.checks.clone());
    if let Some(artifact) = &report.findings_artifact {
        acc.artifacts
            .push(ArtifactPointer::from_findings(artifact, source));
    }
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.add_total(total);
    let inline = canonical_family_findings(source, &report.findings);
    let counts = if report.severity_counts.is_empty() {
        severity_histogram(inline.iter().map(|finding| finding.severity.as_str()))
    } else {
        report.severity_counts.clone()
    };
    acc.add_severity_counts(&counts, total);
    acc.push_findings(inline);
    acc.truncated |= report.findings_truncated;
    if !report.coverage.complete {
        acc.degraded = true;
        acc.push_reason("design coverage incomplete");
    }
}

fn accumulate_documentation(
    acc: &mut Accumulator,
    report: Option<&DocumentationReport>,
    source: Option<&str>,
) {
    let Some(report) = report else {
        acc.degraded = true;
        acc.push_reason("documentation family report missing");
        return;
    };
    merge_metrics(
        &mut acc.metrics,
        Metrics::Documentation(report.metrics.clone()),
    );
    merge_checks(&mut acc.checks, report.checks.clone());
    if let Some(artifact) = &report.findings_artifact {
        acc.artifacts
            .push(ArtifactPointer::from_findings(artifact, source));
    }
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.add_total(total);
    let inline = canonical_documentation_findings(source, &report.findings);
    let counts = if report.severity_counts.is_empty() {
        severity_histogram(inline.iter().map(|finding| finding.severity.as_str()))
    } else {
        report.severity_counts.clone()
    };
    acc.add_severity_counts(&counts, total);
    acc.push_findings(inline);
    acc.truncated |= report.findings_truncated;
    if !report.coverage.complete {
        acc.degraded = true;
        acc.push_reason("documentation coverage incomplete");
    }
}

fn accumulate_data_architecture(
    acc: &mut Accumulator,
    report: Option<&DataArchitectureReport>,
    source: Option<&str>,
) {
    let Some(report) = report else {
        acc.degraded = true;
        acc.push_reason("data_architecture family report missing");
        return;
    };
    merge_metrics(
        &mut acc.metrics,
        Metrics::DataArchitecture(report.metrics.clone()),
    );
    merge_checks(&mut acc.checks, report.checks.clone());
    if let Some(artifact) = &report.findings_artifact {
        acc.artifacts
            .push(ArtifactPointer::from_findings(artifact, source));
    }
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.add_total(total);
    let inline = canonical_family_findings(source, &report.findings);
    let counts = if report.severity_counts.is_empty() {
        severity_histogram(inline.iter().map(|finding| finding.severity.as_str()))
    } else {
        report.severity_counts.clone()
    };
    acc.add_severity_counts(&counts, total);
    acc.push_findings(inline);
    acc.truncated |= report.findings_truncated;
    if !report.coverage.complete {
        acc.degraded = true;
        acc.push_reason("data_architecture coverage incomplete");
    }
}

fn accumulate_tests(acc: &mut Accumulator, report: Option<&TestsReport>, source: Option<&str>) {
    let Some(report) = report else {
        acc.degraded = true;
        acc.push_reason("tests family report missing");
        return;
    };
    merge_metrics(&mut acc.metrics, Metrics::Tests(report.metrics.clone()));
    merge_checks(&mut acc.checks, report.checks.clone());
    if let Some(gate) = &report.gate {
        merge_gate(&mut acc.gate, tests_gate(gate));
    }
    if let Some(artifact) = &report.findings_artifact {
        acc.artifacts
            .push(ArtifactPointer::from_findings(artifact, source));
    }
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.add_total(total);
    let inline = canonical_family_findings(source, &report.findings);
    let counts = if report.severity_counts.is_empty() {
        severity_histogram(inline.iter().map(|finding| finding.severity.as_str()))
    } else {
        report.severity_counts.clone()
    };
    acc.add_severity_counts(&counts, total);
    acc.push_findings(inline);
    acc.truncated |= report.findings_truncated;
    if !report.coverage.complete {
        acc.degraded = true;
        acc.push_reason("tests coverage incomplete");
    }
}

fn finalize(name: &str, mut acc: Accumulator) -> Aspect {
    if !acc.present {
        return Aspect {
            aspect: name.to_owned(),
            status: AspectStatus::NotRun,
            reason: Some("aspect was not present in the run's families".to_owned()),
            findings_total: 0,
            findings_truncated: false,
            severity_counts: BTreeMap::new(),
            metrics: None,
            gate: None,
            checks: Vec::new(),
            findings: Vec::new(),
            artifacts: Vec::new(),
        };
    }
    let inline_len = u64::try_from(acc.findings.len()).unwrap_or(u64::MAX);
    let findings_total = acc.findings_total.max(inline_len);
    let findings_truncated = acc.truncated || findings_total > inline_len;
    let complete_artifact = acc.artifacts.iter().any(|artifact| artifact.complete);
    if findings_truncated && !complete_artifact {
        acc.degraded = true;
        acc.push_reason("inline findings truncated without a complete finding-list artifact");
    }
    let (status, reason) = if acc.degraded {
        let reason = if acc.reasons.is_empty() {
            Some("aspect report is incomplete".to_owned())
        } else {
            Some(acc.reasons.join("; "))
        };
        (AspectStatus::Degraded, reason)
    } else {
        (AspectStatus::Complete, None)
    };
    Aspect {
        aspect: name.to_owned(),
        status,
        reason,
        findings_total,
        findings_truncated,
        severity_counts: acc.severity_counts,
        metrics: acc.metrics,
        gate: acc.gate,
        checks: acc.checks,
        findings: acc.findings,
        artifacts: acc.artifacts,
    }
}

fn duplication_metrics(report: &DuplicationReport) -> DuplicationMetrics {
    DuplicationMetrics {
        files: report.files,
        loc: report.loc,
        clusters: report.clusters,
        clusters_retained: report.clusters_retained,
        items_returned: report.items_returned,
        items_omitted: report.items_omitted,
        duplicated_lines: report.duplicated_lines,
        ratio_bp: report.ratio_bp,
        removable_lines: report.removable_lines,
        removable_ratio_bp: report.removable_ratio_bp,
        exact_normalized_duplicated_lines: report.exact_normalized_duplicated_lines,
        exact_normalized_ratio_bp: report.exact_normalized_ratio_bp,
        files_with_duplicates: report.files_with_duplicates,
        loc_parsed: report.units.loc_parsed,
    }
}

/// Severity of one duplication cluster: actionable clusters are warnings, others are low.
#[must_use]
pub(crate) fn cluster_severity(cluster: &DuplicationCluster) -> &'static str {
    if cluster.actionable { "warning" } else { "low" }
}

fn duplication_findings(source: Option<&str>, clusters: &[DuplicationCluster]) -> Vec<Finding> {
    clusters
        .iter()
        .map(|cluster| {
            let (path, start_line, end_line) = cluster.locations.first().map_or_else(
                || (String::new(), 0, 0),
                |location| {
                    (
                        location.path.clone(),
                        location.start_line,
                        location.end_line,
                    )
                },
            );
            let file_line = format!("{path}:{start_line}");
            Finding {
                rule: format!("duplication_{}", cluster.kind),
                severity: cluster_severity(cluster).to_owned(),
                message: format!(
                    "{} duplicated line(s) across {} location(s) ({} tokens, similarity {} bp)",
                    cluster.lines, cluster.locations_total, cluster.tokens, cluster.similarity
                ),
                path,
                start_line,
                end_line,
                file_line,
                evidence: None,
                heuristic: false,
                hint: Some(format!(
                    "Review and consolidate the {} duplicate cluster.",
                    cluster.kind
                )),
                source: source.map(str::to_owned),
            }
        })
        .collect()
}

/// Canonical finding records for one family finding list, preserving order.
#[must_use]
pub(crate) fn canonical_family_findings(
    source: Option<&str>,
    findings: &[FamilyFinding],
) -> Vec<Finding> {
    findings
        .iter()
        .map(|finding| Finding {
            rule: finding.rule.clone(),
            severity: finding.severity.clone(),
            message: finding.message.clone(),
            path: finding.path.clone(),
            start_line: finding.start_line,
            end_line: finding.end_line,
            file_line: format!("{}:{}", finding.path, finding.start_line),
            evidence: finding.evidence.clone(),
            heuristic: finding.heuristic,
            hint: Some(finding.hint.clone()),
            source: source.map(str::to_owned),
        })
        .collect()
}

/// Canonical finding records for one documentation finding list, preserving order.
#[must_use]
pub(crate) fn canonical_documentation_findings(
    source: Option<&str>,
    findings: &[DocumentationFinding],
) -> Vec<Finding> {
    findings
        .iter()
        .map(|finding| Finding {
            rule: finding.rule.clone(),
            severity: finding.severity.clone(),
            message: finding.message.clone(),
            path: finding.path.clone(),
            start_line: finding.start_line,
            end_line: finding.end_line,
            file_line: format!("{}:{}", finding.path, finding.start_line),
            evidence: finding.evidence.clone(),
            heuristic: finding.heuristic,
            hint: Some(finding.hint.clone()),
            source: source.map(str::to_owned),
        })
        .collect()
}

fn duplication_checks(report: &DuplicationReport) -> Vec<FamilyCheck> {
    let mut checks = vec![
        FamilyCheck {
            name: "coverage".to_owned(),
            status: if report.coverage.complete {
                FamilyCheckStatus::Computed
            } else {
                FamilyCheckStatus::Unverified
            },
            reason: (!report.coverage.complete).then(|| "file coverage incomplete".to_owned()),
        },
        FamilyCheck {
            name: "discovery".to_owned(),
            status: if report.discovery.complete {
                FamilyCheckStatus::Computed
            } else {
                FamilyCheckStatus::Unverified
            },
            reason: (!report.discovery.complete).then(|| match &report.discovery.cursor {
                Some(cursor) => format!("discovery incomplete (resume cursor {cursor})"),
                None => "discovery incomplete".to_owned(),
            }),
        },
        FamilyCheck {
            name: "delivery".to_owned(),
            status: if report.delivery.complete {
                FamilyCheckStatus::Computed
            } else {
                FamilyCheckStatus::Unverified
            },
            reason: (!report.delivery.complete).then(|| "inline delivery truncated".to_owned()),
        },
    ];
    if let Some(gate) = &report.gate {
        let computed = gate.verdict != "indeterminate";
        checks.push(FamilyCheck {
            name: "gate".to_owned(),
            status: if computed {
                FamilyCheckStatus::Computed
            } else {
                FamilyCheckStatus::Unverified
            },
            reason: if computed {
                None
            } else {
                Some(
                    gate.indeterminate_reason
                        .clone()
                        .unwrap_or_else(|| "gate indeterminate".to_owned()),
                )
            },
        });
    }
    checks
}

fn duplication_gate(gate: &DuplicationGate) -> Gate {
    Gate {
        verdict: gate.verdict.clone(),
        enforced: gate.enforced,
        reason: gate.indeterminate_reason.clone(),
        metrics: gate
            .metrics
            .iter()
            .map(|metric| GateMetric {
                id: metric.id.clone(),
                verdict: metric.verdict.clone(),
                value_bp: Some(u32::from(metric.value_bp)),
                threshold_bp: Some(gate.threshold_bp),
                advisory: metric.advisory,
            })
            .collect(),
    }
}

fn tests_gate(gate: &TestsGate) -> Gate {
    Gate {
        verdict: gate.verdict.clone(),
        enforced: gate.enforced,
        reason: gate.reason.clone(),
        metrics: gate
            .metrics
            .iter()
            .map(|metric| GateMetric {
                id: metric.metric.clone(),
                verdict: metric.verdict.clone(),
                value_bp: metric.value_bp,
                threshold_bp: Some(metric.threshold_bp),
                advisory: !gate.enforced,
            })
            .collect(),
    }
}

fn merge_metrics(target: &mut Option<Metrics>, incoming: Metrics) {
    let Some(existing) = target.as_mut() else {
        *target = Some(incoming);
        return;
    };
    match (existing, incoming) {
        (Metrics::Duplication(existing), Metrics::Duplication(incoming)) => {
            merge_duplication_metrics(existing, &incoming);
        }
        (Metrics::Design(existing), Metrics::Design(incoming)) => {
            merge_design_metrics(existing, &incoming);
        }
        (Metrics::Documentation(existing), Metrics::Documentation(incoming)) => {
            merge_documentation_metrics(existing, &incoming);
        }
        (Metrics::DataArchitecture(existing), Metrics::DataArchitecture(incoming)) => {
            merge_data_architecture_metrics(existing, &incoming);
        }
        (Metrics::Tests(existing), Metrics::Tests(incoming)) => {
            merge_tests_metrics(existing, &incoming);
        }
        _ => {}
    }
}

fn merge_duplication_metrics(existing: &mut DuplicationMetrics, incoming: &DuplicationMetrics) {
    existing.files = existing.files.saturating_add(incoming.files);
    existing.loc = existing.loc.saturating_add(incoming.loc);
    existing.clusters = existing.clusters.saturating_add(incoming.clusters);
    existing.clusters_retained = existing
        .clusters_retained
        .saturating_add(incoming.clusters_retained);
    existing.items_returned = existing
        .items_returned
        .saturating_add(incoming.items_returned);
    existing.items_omitted = existing
        .items_omitted
        .saturating_add(incoming.items_omitted);
    existing.duplicated_lines = existing
        .duplicated_lines
        .saturating_add(incoming.duplicated_lines);
    existing.removable_lines = existing
        .removable_lines
        .saturating_add(incoming.removable_lines);
    existing.exact_normalized_duplicated_lines = existing
        .exact_normalized_duplicated_lines
        .saturating_add(incoming.exact_normalized_duplicated_lines);
    existing.files_with_duplicates = existing
        .files_with_duplicates
        .saturating_add(incoming.files_with_duplicates);
    existing.loc_parsed = existing.loc_parsed.saturating_add(incoming.loc_parsed);
    let denominator = if existing.loc_parsed > 0 {
        existing.loc_parsed
    } else {
        existing.loc
    };
    existing.ratio_bp = ratio_bp(existing.duplicated_lines, denominator);
    existing.removable_ratio_bp = ratio_bp(existing.removable_lines, denominator);
    existing.exact_normalized_ratio_bp =
        ratio_bp(existing.exact_normalized_duplicated_lines, denominator);
}

fn merge_design_metrics(existing: &mut DesignMetrics, incoming: &DesignMetrics) {
    existing.functions_analyzed = existing
        .functions_analyzed
        .saturating_add(incoming.functions_analyzed);
    existing.functions_over_length = existing
        .functions_over_length
        .saturating_add(incoming.functions_over_length);
    existing.functions_over_parameters = existing
        .functions_over_parameters
        .saturating_add(incoming.functions_over_parameters);
    existing.functions_over_nesting = existing
        .functions_over_nesting
        .saturating_add(incoming.functions_over_nesting);
    existing.boolean_flag_parameters = existing
        .boolean_flag_parameters
        .saturating_add(incoming.boolean_flag_parameters);
    existing.wildcard_imports = existing
        .wildcard_imports
        .saturating_add(incoming.wildcard_imports);
    existing.typing_hygiene_issues = existing
        .typing_hygiene_issues
        .saturating_add(incoming.typing_hygiene_issues);
    existing.missing_annotations = existing
        .missing_annotations
        .saturating_add(incoming.missing_annotations);
    existing.suppressions_total = existing
        .suppressions_total
        .saturating_add(incoming.suppressions_total);
    for (rule, count) in &incoming.suppressions_by_rule {
        let entry = existing
            .suppressions_by_rule
            .entry(rule.clone())
            .or_insert(0);
        *entry = entry.saturating_add(*count);
    }
    existing
        .suppressions
        .extend(incoming.suppressions.iter().cloned());
    existing.suppressions_truncated |= incoming.suppressions_truncated;
    existing.cycles = existing.cycles.saturating_add(incoming.cycles);
    existing.dead_code_candidates = existing
        .dead_code_candidates
        .saturating_add(incoming.dead_code_candidates);
    existing.architecture_violations = existing
        .architecture_violations
        .saturating_add(incoming.architecture_violations);
    existing.high_fan_out_modules = existing
        .high_fan_out_modules
        .saturating_add(incoming.high_fan_out_modules);
    existing.graph_nodes = existing.graph_nodes.saturating_add(incoming.graph_nodes);
    existing.graph_edges = existing.graph_edges.saturating_add(incoming.graph_edges);
    existing.graph_truncated |= incoming.graph_truncated;
    existing.files_analyzed = existing
        .files_analyzed
        .saturating_add(incoming.files_analyzed);
}

fn merge_documentation_metrics(
    existing: &mut DocumentationMetrics,
    incoming: &DocumentationMetrics,
) {
    existing.documented_symbols = existing
        .documented_symbols
        .saturating_add(incoming.documented_symbols);
    existing.total_symbols = existing
        .total_symbols
        .saturating_add(incoming.total_symbols);
    let (bp, percent) = doc_coverage_bp(existing.documented_symbols, existing.total_symbols);
    existing.doc_coverage_bp = bp;
    existing.doc_coverage_percent = percent;
    existing.files_analyzed = existing
        .files_analyzed
        .saturating_add(incoming.files_analyzed);
    existing.files.extend(incoming.files.iter().cloned());
}

fn merge_data_architecture_metrics(
    existing: &mut DataArchitectureMetrics,
    incoming: &DataArchitectureMetrics,
) {
    existing.migrations = existing.migrations.saturating_add(incoming.migrations);
    existing.tables = existing.tables.saturating_add(incoming.tables);
    existing.models = existing.models.saturating_add(incoming.models);
    existing.foreign_keys = existing.foreign_keys.saturating_add(incoming.foreign_keys);
    existing.migrations_replayed = existing
        .migrations_replayed
        .saturating_add(incoming.migrations_replayed);
    existing.immutability_compared = existing
        .immutability_compared
        .saturating_add(incoming.immutability_compared);
    existing.files_analyzed = existing
        .files_analyzed
        .saturating_add(incoming.files_analyzed);
}

fn merge_tests_metrics(existing: &mut TestsMetrics, incoming: &TestsMetrics) {
    let existing_weight = existing.files_analyzed;
    let incoming_weight = incoming.files_analyzed;
    existing.coverage_lines_bp = weighted_coverage_bp(
        existing.coverage_lines_bp,
        incoming.coverage_lines_bp,
        existing_weight,
        incoming_weight,
    );
    existing.coverage_functions_bp = weighted_coverage_bp(
        existing.coverage_functions_bp,
        incoming.coverage_functions_bp,
        existing_weight,
        incoming_weight,
    );
    existing.coverage_branches_bp = weighted_coverage_bp(
        existing.coverage_branches_bp,
        incoming.coverage_branches_bp,
        existing_weight,
        incoming_weight,
    );
    existing.files_analyzed = existing_weight.saturating_add(incoming_weight);
    existing.skipped_tests = existing
        .skipped_tests
        .saturating_add(incoming.skipped_tests);
    existing.assertion_free_tests = existing
        .assertion_free_tests
        .saturating_add(incoming.assertion_free_tests);
    existing.tests_found = existing.tests_found.saturating_add(incoming.tests_found);
    existing.empty_tests = existing.empty_tests.saturating_add(incoming.empty_tests);
    existing.tautological_tests = existing
        .tautological_tests
        .saturating_add(incoming.tautological_tests);
    existing.self_referential_tests = existing
        .self_referential_tests
        .saturating_add(incoming.self_referential_tests);
    existing.unawaited_tests = existing
        .unawaited_tests
        .saturating_add(incoming.unawaited_tests);
    existing.silent_return_tests = existing
        .silent_return_tests
        .saturating_add(incoming.silent_return_tests);
    existing.scenarios_found = existing
        .scenarios_found
        .saturating_add(incoming.scenarios_found);
    existing.scenarios_without_check = existing
        .scenarios_without_check
        .saturating_add(incoming.scenarios_without_check);
    existing.steps_without_check = existing
        .steps_without_check
        .saturating_add(incoming.steps_without_check);
    existing.absence_only_scenarios = existing
        .absence_only_scenarios
        .saturating_add(incoming.absence_only_scenarios);
    existing.unbound_steps = existing
        .unbound_steps
        .saturating_add(incoming.unbound_steps);
    existing.unverified_scenarios = existing
        .unverified_scenarios
        .saturating_add(incoming.unverified_scenarios);
    existing.flaky_tests = existing.flaky_tests.saturating_add(incoming.flaky_tests);
    existing.patch_covered_lines = existing
        .patch_covered_lines
        .saturating_add(incoming.patch_covered_lines);
    existing.patch_total_lines = existing
        .patch_total_lines
        .saturating_add(incoming.patch_total_lines);
}

fn weighted_coverage_bp(
    left: Option<u32>,
    right: Option<u32>,
    left_weight: u64,
    right_weight: u64,
) -> Option<u32> {
    let (left, right) = (left?, right?);
    let total_weight = left_weight.saturating_add(right_weight);
    if total_weight == 0 {
        let mean = (u64::from(left) + u64::from(right)).div_ceil(2);
        return Some(u32::try_from(mean).unwrap_or(10_000));
    }
    let weighted =
        u128::from(left) * u128::from(left_weight) + u128::from(right) * u128::from(right_weight);
    let rounded = (weighted + u128::from(total_weight) / 2) / u128::from(total_weight);
    Some(u32::try_from(rounded.min(10_000)).unwrap_or(10_000))
}

fn ratio_bp(part: u64, whole: u64) -> u16 {
    if whole == 0 {
        return 0;
    }
    let scaled = (u128::from(part) * 10_000 + u128::from(whole) / 2) / u128::from(whole);
    u16::try_from(scaled.min(10_000)).unwrap_or(10_000)
}

fn doc_coverage_bp(documented: u64, total: u64) -> (u32, u32) {
    if total == 0 {
        return (10_000, 100);
    }
    let scaled = u128::from(documented) * 10_000 + u128::from(total) / 2;
    let bp = u32::try_from((scaled / u128::from(total)).min(10_000)).unwrap_or(10_000);
    (bp, bp / 100)
}

fn merge_gate(target: &mut Option<Gate>, incoming: Gate) {
    let Some(existing) = target.as_mut() else {
        *target = Some(incoming);
        return;
    };
    existing.verdict = worse_verdict(&existing.verdict, &incoming.verdict);
    existing.enforced |= incoming.enforced;
    existing.reason = merge_reasons(existing.reason.take(), incoming.reason);
    existing.metrics.extend(incoming.metrics);
}

fn worse_verdict(left: &str, right: &str) -> String {
    if verdict_rank(right) > verdict_rank(left) {
        right.to_owned()
    } else {
        left.to_owned()
    }
}

fn verdict_rank(verdict: &str) -> u8 {
    match verdict {
        "fail" => 3,
        "indeterminate" => 2,
        "pass" => 1,
        _ => 0,
    }
}

fn merge_reasons(left: Option<String>, right: Option<String>) -> Option<String> {
    match (left, right) {
        (None, None) => None,
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (Some(left), Some(right)) if left.is_empty() => Some(right),
        (Some(left), Some(right)) if right.is_empty() => Some(left),
        (Some(left), Some(right)) if left == right => Some(left),
        (Some(left), Some(right)) => Some(format!("{left}; {right}")),
    }
}

fn merge_checks(target: &mut Vec<FamilyCheck>, incoming: Vec<FamilyCheck>) {
    for check in incoming {
        merge_check(target, check);
    }
}

fn merge_check(checks: &mut Vec<FamilyCheck>, incoming: FamilyCheck) {
    let Some(existing) = checks.iter_mut().find(|check| check.name == incoming.name) else {
        checks.push(incoming);
        return;
    };
    let status = merge_check_status(existing.status, incoming.status);
    let reason = merge_reasons(existing.reason.take(), incoming.reason);
    existing.status = status;
    existing.reason = match status {
        FamilyCheckStatus::Computed => None,
        FamilyCheckStatus::NotComputed => Some(reason.unwrap_or_else(|| "not computed".to_owned())),
        FamilyCheckStatus::Unverified => {
            Some(reason.unwrap_or_else(|| "partially computed across sources".to_owned()))
        }
    };
}

fn merge_check_status(left: FamilyCheckStatus, right: FamilyCheckStatus) -> FamilyCheckStatus {
    match (left, right) {
        (FamilyCheckStatus::Computed, FamilyCheckStatus::Computed) => FamilyCheckStatus::Computed,
        (FamilyCheckStatus::NotComputed, FamilyCheckStatus::NotComputed) => {
            FamilyCheckStatus::NotComputed
        }
        _ => FamilyCheckStatus::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_reports_add_up_the_tests_that_cannot_fail() {
        let one = TestsMetrics {
            tests_found: 10,
            skipped_tests: 1,
            assertion_free_tests: 2,
            empty_tests: 3,
            tautological_tests: 4,
            self_referential_tests: 5,
            unawaited_tests: 6,
            silent_return_tests: 7,
            ..TestsMetrics::default()
        };
        let mut merged = one.clone();
        merge_tests_metrics(&mut merged, &one);
        let found = [
            merged.tests_found,
            merged.skipped_tests,
            merged.assertion_free_tests,
            merged.empty_tests,
            merged.tautological_tests,
            merged.self_referential_tests,
            merged.unawaited_tests,
            merged.silent_return_tests,
        ];
        assert_eq!(found, [20, 2, 4, 6, 8, 10, 12, 14]);
    }
}
