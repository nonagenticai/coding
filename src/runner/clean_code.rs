//! Consolidated clean-code report summary (`coding.clean_code/1`).
//!
//! Pure shaping over an analyze job's `analysis[]`: no store, no persistence, no new job kind or
//! route. For each clean-code aspect (`duplication`, `design`, `documentation`,
//! `data_architecture`, `tests`) the summary carries finding counts by severity, headline
//! metrics, the gate verdict, per-check tri-state status and bounded inline findings with their
//! file and line. An aspect absent from every source report is `not_run` (never clean), an
//! incomplete or degraded aspect is `degraded`, and duplication's `report: "artifact"` pointer
//! is surfaced beside its bounded inline counts.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::runner::result::{
    AnalysisReport, DataArchitectureMetrics, DataArchitectureReport, DesignMetrics, DesignReport,
    DocumentationFinding, DocumentationMetrics, DocumentationReport, DuplicationArtifactManifest,
    DuplicationCluster, DuplicationGate, DuplicationReport, DuplicationTruncationReason,
    FamilyCheck, FamilyCheckStatus, FamilyFinding, FamilyReport, FamilyStatus, TestsGate,
    TestsMetrics, TestsReport,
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

/// Maximum findings carried inline per aspect. Remaining findings are described by
/// [`Aspect::findings_total`] and [`Aspect::findings_truncated`].
pub const MAX_INLINE_FINDINGS: usize = 100;

/// Consolidated clean-code summary derived from an analyze job's `analysis[]`.
///
/// Complete only when all five aspects are present in the run's families and every aspect is
/// complete. Nothing here is stored: the summary is derived per read from the job result.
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
    /// Finding counts by severity over the inline `findings` list.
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
    /// Complete finding-list artifact pointers (duplication `report: "artifact"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<DuplicationArtifactManifest>,
}

impl Aspect {
    /// Whether the aspect ran to completion.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.status, AspectStatus::Complete)
    }

    /// The first complete finding-list artifact pointer, if any.
    #[must_use]
    pub fn artifact(&self) -> Option<&DuplicationArtifactManifest> {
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

#[derive(Default)]
struct Accumulator {
    present: bool,
    degraded: bool,
    reasons: Vec<String>,
    findings_total: u64,
    findings: Vec<Finding>,
    metrics: Option<Metrics>,
    gate: Option<Gate>,
    checks: Vec<FamilyCheck>,
    artifacts: Vec<DuplicationArtifactManifest>,
}

impl Accumulator {
    fn push_reason(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !reason.is_empty() && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    fn push_findings(&mut self, total: u64, findings: impl IntoIterator<Item = Finding>) {
        self.findings_total = self.findings_total.saturating_add(total);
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
        acc.artifacts.push(artifact.clone());
    }
    let total = u64::try_from(report.clusters.max(report.items.len())).unwrap_or(u64::MAX);
    acc.push_findings(total, duplication_findings(source, &report.items));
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
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.push_findings(total, family_findings(source, &report.findings));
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
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.push_findings(total, documentation_findings(source, &report.findings));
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
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.push_findings(total, family_findings(source, &report.findings));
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
    let total = u64::try_from(report.findings_total.max(report.findings.len())).unwrap_or(u64::MAX);
    acc.push_findings(total, family_findings(source, &report.findings));
    if !report.coverage.complete {
        acc.degraded = true;
        acc.push_reason("tests coverage incomplete");
    }
}

fn finalize(name: &str, acc: Accumulator) -> Aspect {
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
    let mut severity_counts = BTreeMap::new();
    for finding in &acc.findings {
        let severity = finding.severity.trim().to_ascii_lowercase();
        let severity = if severity.is_empty() {
            "unknown".to_owned()
        } else {
            severity
        };
        *severity_counts.entry(severity).or_insert(0) += 1;
    }
    let inline_len = u64::try_from(acc.findings.len()).unwrap_or(u64::MAX);
    let findings_total = acc.findings_total.max(inline_len);
    let findings_truncated = findings_total > inline_len;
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
        severity_counts,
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
            let severity = if cluster.actionable { "warning" } else { "low" };
            Finding {
                rule: format!("duplication_{}", cluster.kind),
                severity: severity.to_owned(),
                message: format!(
                    "{} duplicated line(s) across {} location(s) ({} tokens, similarity {} bp)",
                    cluster.lines, cluster.locations_total, cluster.tokens, cluster.similarity
                ),
                path,
                start_line,
                end_line,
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

fn family_findings(source: Option<&str>, findings: &[FamilyFinding]) -> Vec<Finding> {
    findings
        .iter()
        .map(|finding| Finding {
            rule: finding.rule.clone(),
            severity: finding.severity.clone(),
            message: finding.message.clone(),
            path: finding.path.clone(),
            start_line: finding.start_line,
            end_line: finding.end_line,
            evidence: finding.evidence.clone(),
            heuristic: finding.heuristic,
            hint: Some(finding.hint.clone()),
            source: source.map(str::to_owned),
        })
        .collect()
}

fn documentation_findings(source: Option<&str>, findings: &[DocumentationFinding]) -> Vec<Finding> {
    findings
        .iter()
        .map(|finding| Finding {
            rule: finding.rule.clone(),
            severity: finding.severity.clone(),
            message: finding.message.clone(),
            path: finding.path.clone(),
            start_line: finding.start_line,
            end_line: finding.end_line,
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
