//! Evidence insight collectors for `POST /api/evidence/insights`.
//!
//! Each insight type maps to real deterministic data already computed by the service:
//! architecture (graph + architecture bundle + analyses + rules), security (in-process rule
//! catalog plus stored scan metadata), performance (static complexity + historical job
//! durations), maintainability (graph analyses), quality (persisted quality scores + duplication
//! and test history), and testing (run history, failures, flaky statistics). Missing signals are
//! reported as `missing`/`degraded` with a reason, never fabricated.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::AppState;
use crate::error::AppError;
use crate::intelligence::analyses::{AnalysesReport, AnalysisKind, analyse};
use crate::intelligence::architecture::{self, ArchitectureBundle};
use crate::intelligence::stats::{self, GraphStatsReport};
use crate::intelligence::{Graph, MAX_INTELLIGENCE_BYTES, MAX_INTELLIGENCE_FILES, Scope};
use crate::routes::annotations::engine::bundle::{
    EvidenceContext, RawFinding, base_draft, filtered_text_tree, job_citation, load_revision_tree,
    scope_from_view, select_scope, table_citation,
};
use crate::routes::annotations::engine::evidence_quality_testing::{
    collect_quality, collect_testing,
};
use crate::routes::annotations::engine::types::{
    EvidenceBundle, EvidenceInsightsRequest, InsightType, MAX_EVIDENCE_JOB_ROWS,
};
use crate::routes::annotations::engine::validate::{parse_insight_type, validate_evidence_query};
use crate::routes::security::engine::scan as security_scan;
use crate::symbols;
use crate::tenant::TenantId;
use crate::workspace::Tree;

/// Complexity threshold above which a function produces a finding.
const COMPLEXITY_THRESHOLD: u32 = 10;
/// Most files one performance complexity pass reads.
const MAX_COMPLEXITY_FILES: usize = 1_000;
/// Largest source file the complexity pass reads, in bytes.
const MAX_COMPLEXITY_FILE_BYTES: usize = 512 * 1024;
/// Most functions one complexity pass analyses.
const MAX_COMPLEXITY_FUNCTIONS: usize = 2_000;
/// Most functions extracted from one file.
const MAX_FUNCTIONS_PER_FILE: usize = 200;

/// Request handler core for `POST /api/evidence/insights`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid insight type, workspace id, revision, scope or item cap,
/// `workspace_not_found`/`revision_not_found` (404) for a missing or foreign target, and
/// `AppError::Database` when a query fails.
pub async fn insights(
    state: &AppState,
    tenant: &TenantId,
    req: &EvidenceInsightsRequest,
) -> Result<EvidenceBundle, AppError> {
    let insight_type = parse_insight_type(&req.insight_type).map_err(AppError::BadRequest)?;
    let query = validate_evidence_query(
        &req.workspace_id,
        req.revision,
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
        req.max_items,
    )
    .map_err(AppError::BadRequest)?;
    let (_meta, revision, tree) = load_revision_tree(
        &state.pool,
        tenant.as_str(),
        &query.workspace_id,
        query.revision,
    )
    .await?;
    let scope = scope_from_view(&query.scope);
    let ctx = EvidenceContext {
        pool: &state.pool,
        tenant: tenant.as_str(),
        workspace_id: &query.workspace_id,
        revision,
        revision_requested: query.revision,
        scope_view: &query.scope,
        scope: &scope,
        tree: &tree,
        max_items: query.max_items,
    };
    match insight_type {
        InsightType::Architecture => Ok(collect_architecture(&ctx)?),
        InsightType::Security => collect_security(&ctx).await,
        InsightType::Performance => collect_performance(&ctx).await,
        InsightType::Maintainability => Ok(collect_maintainability(&ctx)?),
        InsightType::Quality => collect_quality(&ctx).await,
        InsightType::Testing => collect_testing(&ctx).await,
    }
}

fn record_selection_signal(
    draft: &mut crate::routes::annotations::engine::bundle::BundleDraft,
    selected_len: usize,
    selected_bytes: usize,
) {
    let capped = selected_len >= MAX_INTELLIGENCE_FILES
        || u64::try_from(selected_bytes).unwrap_or(u64::MAX) >= MAX_INTELLIGENCE_BYTES;
    if capped {
        draft.add_signal(
            "workspace_scope",
            "degraded",
            Some("intelligence selection cap reached; some workspace files were not read"),
            json!({"files_selected": selected_len, "bytes_selected": selected_bytes}),
        );
    } else {
        draft.add_signal(
            "workspace_scope",
            "available",
            None,
            json!({"files_selected": selected_len, "bytes_selected": selected_bytes}),
        );
    }
}

fn selected_bytes(selected: &BTreeMap<&str, &str>) -> usize {
    selected.values().map(|text| text.len()).sum()
}

pub(crate) fn graph_facts_value(graph: &Graph, report: &GraphStatsReport) -> Value {
    let top_fan_in = report
        .top_fan_in
        .iter()
        .take(10)
        .map(|entry| {
            json!({
                "id": entry.id,
                "name": entry.name,
                "kind": entry.kind,
                "fan_in": entry.fan_in,
                "fan_out": entry.fan_out,
            })
        })
        .collect::<Vec<_>>();
    let top_fan_out = report
        .top_fan_out
        .iter()
        .take(10)
        .map(|entry| {
            json!({
                "id": entry.id,
                "name": entry.name,
                "kind": entry.kind,
                "fan_in": entry.fan_in,
                "fan_out": entry.fan_out,
            })
        })
        .collect::<Vec<_>>();
    let pagerank = report
        .pagerank
        .iter()
        .take(10)
        .map(|entry| {
            json!({
                "id": entry.id,
                "name": entry.name,
                "kind": entry.kind,
                "score_micros": entry.score_micros,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "applicable": true,
        "digest": graph.digest,
        "nodes": graph.nodes.len(),
        "edges": graph.edges.len(),
        "files_parsed": graph.files_parsed,
        "files_skipped": graph.files_skipped,
        "truncated": graph.truncated,
        "unsupported_files": graph.unsupported.len(),
        "nodes_by_kind": report.nodes_by_kind,
        "edges_by_kind": report.edges_by_kind,
        "top_fan_in": top_fan_in,
        "top_fan_out": top_fan_out,
        "pagerank": pagerank,
        "pagerank_approximate": report.pagerank_approximate,
        "stats_truncated": report.truncated,
        "stats_digest": report.digest,
    })
}

fn severity_for_complexity(complexity: u32) -> &'static str {
    if complexity >= 25 {
        "high"
    } else if complexity >= 15 {
        "medium"
    } else {
        "low"
    }
}

/// Pure complexity analysis used by the performance insight.
#[derive(Debug, Clone)]
pub(crate) struct ComplexityFacts {
    pub(crate) metrics: Value,
    pub(crate) findings: Vec<RawFinding>,
    pub(crate) truncated: bool,
}

/// Compute static complexity hotspots over the scoped workspace files.
///
/// # Errors
///
/// `AppError::BadRequest` when the scope prefix or globs are invalid.
#[allow(clippy::too_many_lines)] // reason: one linear static-complexity pass over scoped files.
pub(crate) fn compute_complexity(
    tree: &Tree,
    scope: &Scope,
    max_items: u32,
) -> Result<ComplexityFacts, AppError> {
    let selected = select_scope(tree, scope)?;
    let mut files_selected = 0usize;
    let mut files_analyzed = 0usize;
    let mut files_skipped = 0usize;
    let mut functions_analyzed = 0usize;
    let mut truncated = false;
    let mut complexity_total = 0.0_f64;
    let mut max_complexity = 0u32;
    let mut high_count = 0u64;
    let mut total_lines = 0u64;
    let mut ranked: Vec<symbols::FunctionMetric> = Vec::new();
    let mut findings: Vec<RawFinding> = Vec::new();
    for (path, text) in &selected {
        if files_selected >= MAX_COMPLEXITY_FILES {
            truncated = true;
            break;
        }
        files_selected += 1;
        if !symbols::supports_path(path) {
            files_skipped += 1;
            continue;
        }
        if text.len() > MAX_COMPLEXITY_FILE_BYTES {
            files_skipped += 1;
            truncated = true;
            continue;
        }
        files_analyzed += 1;
        let metrics = symbols::function_metrics(path, text, MAX_FUNCTIONS_PER_FILE);
        if metrics.len() >= MAX_FUNCTIONS_PER_FILE {
            truncated = true;
        }
        for metric in metrics {
            if functions_analyzed >= MAX_COMPLEXITY_FUNCTIONS {
                truncated = true;
                break;
            }
            functions_analyzed += 1;
            complexity_total += f64::from(metric.complexity);
            max_complexity = max_complexity.max(metric.complexity);
            total_lines = total_lines.saturating_add(u64::from(metric.lines));
            if metric.complexity >= COMPLEXITY_THRESHOLD {
                high_count = high_count.saturating_add(1);
                let finding = RawFinding::new(
                    "complexity",
                    "performance.high_complexity",
                    "complexity",
                    severity_for_complexity(metric.complexity),
                    format!("High complexity function {}", metric.name),
                    format!(
                        "function {} in {} has cyclomatic complexity {} over {} lines",
                        metric.name, metric.path, metric.complexity, metric.lines
                    ),
                )
                .at_path(
                    metric.path.clone(),
                    Some(metric.start_line),
                    Some(metric.end_line),
                )
                .with_details(json!({
                    "name": metric.name,
                    "kind": metric.kind,
                    "complexity": metric.complexity,
                    "lines": metric.lines,
                    "threshold": COMPLEXITY_THRESHOLD,
                    "start_line": metric.start_line,
                    "end_line": metric.end_line,
                }));
                findings.push(finding);
            }
            ranked.push(metric);
        }
    }
    ranked.sort_by(|left, right| {
        right
            .complexity
            .cmp(&left.complexity)
            .then_with(|| right.lines.cmp(&left.lines))
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.name.cmp(&right.name))
    });
    let cap = usize::try_from(max_items).unwrap_or(usize::MAX);
    let top = ranked
        .iter()
        .take(cap.clamp(1, 20))
        .map(|metric| {
            json!({
                "path": metric.path,
                "name": metric.name,
                "kind": metric.kind,
                "complexity": metric.complexity,
                "lines": metric.lines,
                "start_line": metric.start_line,
                "end_line": metric.end_line,
            })
        })
        .collect::<Vec<_>>();
    let average_complexity = if functions_analyzed == 0 {
        0.0
    } else {
        let count = f64::from(u32::try_from(functions_analyzed).unwrap_or(u32::MAX));
        (complexity_total / count * 100.0).round() / 100.0
    };
    Ok(ComplexityFacts {
        metrics: json!({
            "files_selected": files_selected,
            "files_analyzed": files_analyzed,
            "files_skipped": files_skipped,
            "functions_analyzed": functions_analyzed,
            "complexity_threshold": COMPLEXITY_THRESHOLD,
            "high_complexity_functions": high_count,
            "max_complexity": max_complexity,
            "average_complexity": average_complexity,
            "total_function_lines": total_lines,
            "truncated": truncated,
            "top_functions": top,
            "method": "symbols::function_metrics (tree-sitter cyclomatic complexity)",
        }),
        findings,
        truncated,
    })
}

fn collect_architecture(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let selected = select_scope(ctx.tree, ctx.scope)?;
    let graph = crate::intelligence::graph::build(ctx.tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let bundle: ArchitectureBundle = architecture::build(&graph, &files);
    let stats_report = stats::compute(&graph);
    let kinds = [
        AnalysisKind::Cycles,
        AnalysisKind::Coupling,
        AnalysisKind::Routes,
        AnalysisKind::DeadCode,
        AnalysisKind::Boundaries,
    ];
    let analyses = analyse(&graph, &kinds, &files);
    let mut draft = base_draft(
        "insights",
        Some("architecture"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic architecture facts from the pinned workspace revision: code graph, \
         architecture bundle, analyses and configured rules. Contains no generated prose, no \
         model verdict and no generated fix.",
    );
    draft.set_graph_facts(graph_facts_value(&graph, &stats_report));
    add_architecture_findings(&mut draft, &bundle, &analyses);
    let rules_metrics = match &bundle.rules {
        Some(report) => json!({
            "present": true,
            "passed": report.passed,
            "failed": report.failed,
            "not_computed": report.not_computed,
            "offending_total": report.offending_total,
            "truncated": report.truncated,
            "config_error": report.config_error,
            "digest": report.digest,
        }),
        None => json!({"present": false}),
    };
    let metrics = json!({
        "architecture_schema": bundle.schema,
        "architecture_digest": bundle.digest,
        "components": bundle.components.len(),
        "interfaces": bundle.interfaces.len(),
        "data_entities": bundle.data.len(),
        "external_dependencies": bundle.external_dependencies.len(),
        "integrations": bundle.integrations.len(),
        "entrypoints": bundle.entrypoints.len(),
        "dependency_edges": bundle.dependency_edges.len(),
        "analyses": analyses_metrics(&analyses),
        "architecture_rules": rules_metrics,
    });
    draft.set_metrics(metrics);
    record_selection_signal(&mut draft, selected.len(), selected_bytes(&selected));
    let capped = graph.truncated || analyses.truncated || stats_report.truncated;
    draft.add_signal(
        "graph_analysis",
        if capped { "degraded" } else { "available" },
        capped.then_some("graph or analysis cap truncated output"),
        json!({
            "graph_truncated": graph.truncated,
            "analyses_truncated": analyses.truncated,
            "stats_truncated": stats_report.truncated,
            "files_parsed": graph.files_parsed,
            "files_skipped": graph.files_skipped,
            "digest": analyses.digest,
        }),
    );
    match &bundle.rules {
        Some(report) => draft.add_signal(
            "architecture_rules",
            "available",
            None,
            json!({
                "passed": report.passed,
                "failed": report.failed,
                "not_computed": report.not_computed,
                "truncated": report.truncated,
            }),
        ),
        None => draft.add_signal(
            "architecture_rules",
            "missing",
            Some("no .coding/architecture.json rules configured or loaded"),
            json!({}),
        ),
    }
    Ok(draft.finish(ctx.tree))
}

pub(crate) fn analyses_metrics(analyses: &AnalysesReport) -> Value {
    let cycles = analyses.cycles.as_ref().map_or_else(
        || json!({"computed": false}),
        |report| {
            json!({
                "computed": true,
                "modules": report.modules,
                "edges": report.edges,
                "cycles": report.cycles.len(),
            })
        },
    );
    let coupling = analyses.coupling.as_ref().map_or_else(
        || json!({"computed": false}),
        |rows| json!({"computed": true, "modules": rows.len()}),
    );
    let routes = analyses.routes.as_ref().map_or_else(
        || json!({"computed": false}),
        |rows| json!({"computed": true, "routes": rows.len()}),
    );
    let dead_code = analyses.dead_code.as_ref().map_or_else(
        || json!({"computed": false}),
        |report| {
            json!({
                "computed": true,
                "total": report.total,
                "candidates": report.candidates.len(),
                "truncated": report.truncated,
            })
        },
    );
    let boundaries = analyses.boundaries.as_ref().map_or_else(
        || json!({"computed": false}),
        |report| {
            json!({
                "computed": true,
                "config_found": report.config_found,
                "rules_checked": report.rules_checked,
                "violations": report.violations.len(),
            })
        },
    );
    json!({
        "cycles": cycles,
        "coupling": coupling,
        "routes": routes,
        "dead_code": dead_code,
        "boundaries": boundaries,
        "truncated": analyses.truncated,
        "digest": analyses.digest,
    })
}

#[allow(clippy::too_many_lines)] // reason: one pass mapping each architecture report into findings.
fn add_architecture_findings(
    draft: &mut crate::routes::annotations::engine::bundle::BundleDraft,
    bundle: &ArchitectureBundle,
    analyses: &AnalysesReport,
) {
    if let Some(rules) = &bundle.rules {
        for evaluation in &rules.rules {
            for edge in &evaluation.offending_edges {
                let path = edge.path.clone().or_else(|| edge.from_file.clone());
                let mut finding = RawFinding::new(
                    "architecture_rules",
                    format!("architecture.rule.{}", evaluation.kind),
                    "architecture_rule",
                    "medium",
                    format!("Architecture rule {} failed", evaluation.name),
                    format!(
                        "{} imports {} in violation of rule {} ({})",
                        edge.from, edge.to, evaluation.name, evaluation.kind
                    ),
                )
                .with_details(json!({
                    "rule_index": evaluation.index,
                    "rule_name": evaluation.name,
                    "rule_kind": evaluation.kind,
                    "from": edge.from,
                    "to": edge.to,
                    "from_file": edge.from_file,
                    "to_file": edge.to_file,
                    "truncated": evaluation.truncated,
                }));
                if let Some(path) = path {
                    finding = finding.at_path(path, edge.line, edge.line);
                }
                draft.add_finding(finding);
            }
            if evaluation.status == "fail" && evaluation.offending_edges.is_empty() {
                draft.add_finding(
                    RawFinding::new(
                        "architecture_rules",
                        format!("architecture.rule.{}", evaluation.kind),
                        "architecture_rule",
                        "medium",
                        format!("Architecture rule {} failed", evaluation.name),
                        format!(
                            "rule {} ({}) failed with {} total offending items",
                            evaluation.name, evaluation.kind, evaluation.offending_total
                        ),
                    )
                    .with_details(json!({
                        "rule_index": evaluation.index,
                        "rule_name": evaluation.name,
                        "rule_kind": evaluation.kind,
                        "offending_total": evaluation.offending_total,
                        "violating_units": evaluation.violating_units,
                        "cycles": evaluation.cycles,
                        "truncated": evaluation.truncated,
                    })),
                );
            }
        }
    }
    if let Some(report) = &analyses.boundaries {
        for violation in &report.violations {
            draft.add_finding(
                RawFinding::new(
                    "graph_analysis",
                    "architecture.boundary_violation",
                    "architecture_rule",
                    "medium",
                    format!("Architecture boundary violation: {}", violation.rule),
                    format!(
                        "rule {}: module {} must not import module {}",
                        violation.rule, violation.from_module, violation.to_module
                    ),
                )
                .at_path(violation.from_file.clone(), None, None)
                .with_details(json!({
                    "rule": violation.rule,
                    "from_module": violation.from_module,
                    "to_module": violation.to_module,
                    "from_file": violation.from_file,
                    "to_file": violation.to_file,
                })),
            );
        }
    }
    if let Some(report) = &analyses.cycles {
        for cycle in &report.cycles {
            let modules: Vec<String> = cycle.iter().take(50).cloned().collect();
            draft.add_finding(
                RawFinding::new(
                    "graph_analysis",
                    "architecture.module_cycle",
                    "cycle",
                    "medium",
                    "Module dependency cycle",
                    format!("module dependency cycle: {}", modules.join(" -> ")),
                )
                .with_details(json!({
                    "modules": modules,
                    "cycle_length": cycle.len(),
                    "truncated": cycle.len() > 50,
                })),
            );
        }
    }
}

#[allow(clippy::too_many_lines)] // reason: one assembly of graph analyses and boundary findings.
fn collect_maintainability(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let selected = select_scope(ctx.tree, ctx.scope)?;
    let graph = crate::intelligence::graph::build(ctx.tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let stats_report = stats::compute(&graph);
    let kinds = [
        AnalysisKind::Cycles,
        AnalysisKind::Coupling,
        AnalysisKind::DeadCode,
        AnalysisKind::Boundaries,
    ];
    let analyses = analyse(&graph, &kinds, &files);
    let mut draft = base_draft(
        "insights",
        Some("maintainability"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic maintainability facts from the pinned workspace revision: graph cycles, \
         module coupling, dead-code candidates and boundary violations computed from static \
         edges. Contains no generated prose, no model verdict and no generated fix.",
    );
    draft.set_graph_facts(graph_facts_value(&graph, &stats_report));
    if let Some(report) = &analyses.cycles {
        for cycle in &report.cycles {
            let modules: Vec<String> = cycle.iter().take(50).cloned().collect();
            draft.add_finding(
                RawFinding::new(
                    "graph_analysis",
                    "maintainability.module_cycle",
                    "cycle",
                    "medium",
                    "Module dependency cycle",
                    format!("module dependency cycle: {}", modules.join(" -> ")),
                )
                .with_details(json!({
                    "modules": modules,
                    "cycle_length": cycle.len(),
                    "truncated": cycle.len() > 50,
                })),
            );
        }
    }
    if let Some(report) = &analyses.dead_code {
        for candidate in &report.candidates {
            let display = candidate
                .qualified
                .clone()
                .unwrap_or_else(|| candidate.name.clone());
            draft.add_finding(
                RawFinding::new(
                    "graph_analysis",
                    "maintainability.dead_code_candidate",
                    "dead_code",
                    "low",
                    format!("Unreferenced symbol candidate {display}"),
                    format!(
                        "{} has no inbound call or route reference ({}): {}",
                        display, candidate.reason, candidate.path
                    ),
                )
                .at_path(candidate.path.clone(), candidate.line, candidate.line)
                .with_details(json!({
                    "id": candidate.id,
                    "name": candidate.name,
                    "qualified": candidate.qualified,
                    "kind": candidate.kind,
                    "reason": candidate.reason,
                    "truncated": report.truncated,
                })),
            );
        }
    }
    if let Some(report) = &analyses.boundaries {
        for violation in &report.violations {
            draft.add_finding(
                RawFinding::new(
                    "graph_analysis",
                    "maintainability.boundary_violation",
                    "boundary",
                    "medium",
                    format!("Boundary violation: {}", violation.rule),
                    format!(
                        "rule {}: {} imports {} across a declared boundary",
                        violation.rule, violation.from_module, violation.to_module
                    ),
                )
                .at_path(violation.from_file.clone(), None, None)
                .with_details(json!({
                    "rule": violation.rule,
                    "from_module": violation.from_module,
                    "to_module": violation.to_module,
                    "from_file": violation.from_file,
                    "to_file": violation.to_file,
                })),
            );
        }
    }
    let metrics = json!({
        "analyses": analyses_metrics(&analyses),
        "dead_code_candidates": analyses
            .dead_code
            .as_ref()
            .map_or(0, |report| report.candidates.len()),
        "cycles": analyses.cycles.as_ref().map_or(0, |report| report.cycles.len()),
        "coupling_modules": analyses.coupling.as_ref().map_or(0, Vec::len),
        "boundary_violations": analyses
            .boundaries
            .as_ref()
            .map_or(0, |report| report.violations.len()),
    });
    draft.set_metrics(metrics);
    record_selection_signal(&mut draft, selected.len(), selected_bytes(&selected));
    let capped = graph.truncated || analyses.truncated || stats_report.truncated;
    draft.add_signal(
        "graph_analysis",
        if capped { "degraded" } else { "available" },
        capped.then_some("graph or analysis cap truncated output"),
        json!({
            "graph_truncated": graph.truncated,
            "analyses_truncated": analyses.truncated,
            "stats_truncated": stats_report.truncated,
            "files_parsed": graph.files_parsed,
            "files_skipped": graph.files_skipped,
        }),
    );
    let boundaries_found = analyses
        .boundaries
        .as_ref()
        .is_some_and(|report| report.config_found);
    draft.add_signal(
        "architecture_boundaries",
        if boundaries_found {
            "available"
        } else {
            "missing"
        },
        (!boundaries_found).then_some("no .coding/architecture.json boundary rules in workspace"),
        json!({
            "config_found": boundaries_found,
            "rules_checked": analyses
                .boundaries
                .as_ref()
                .map_or(0, |report| report.rules_checked),
        }),
    );
    Ok(draft.finish(ctx.tree))
}

#[allow(clippy::too_many_lines)] // reason: one scan-to-bundle assembly with explicit coverage signals.
async fn collect_security(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let filtered = filtered_text_tree(ctx.tree, ctx.scope)?;
    let selected_len = filtered.len();
    let selected_byte_count: usize = filtered.values().map(|file| file.data.len()).sum();
    let outcome = security_scan::scan_rules(
        &filtered,
        None,
        security_scan::DEFAULT_SCAN_MAX_FILES,
        None,
        true,
        None,
    );
    let findings_ref = &outcome.findings;
    let risk = security_scan::risk_score(findings_ref);
    let finding_grade = security_scan::finding_grade(findings_ref).to_owned();
    let hotspots = security_scan::hotspots(findings_ref);
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_group: BTreeMap<String, usize> = BTreeMap::new();
    for finding in findings_ref {
        *by_severity
            .entry(finding.severity.as_str().to_owned())
            .or_insert(0) += 1;
        *by_group.entry(finding.group.clone()).or_insert(0) += 1;
    }
    let mut draft = base_draft(
        "insights",
        Some("security"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic in-process security rule matches over the bounded workspace scope plus \
         stored scan metadata. A rule match is a candidate, not proof of exploitability, and a \
         clean result is only the absence of matches. Contains no generated prose, no model \
         verdict and no generated fix.",
    );
    for finding in &outcome.findings {
        draft.add_finding(
            RawFinding::new(
                "security_scan",
                finding.rule_id.clone(),
                finding.category.clone(),
                finding.severity.as_str(),
                finding.name.clone(),
                finding.message.clone(),
            )
            .at_path(finding.path.clone(), Some(finding.line), Some(finding.line))
            .with_details(json!({
                "group": finding.group,
                "confidence": finding.confidence.as_str(),
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "column": finding.column,
                "engine": finding.engine,
                "remediation": crate::intelligence::truncate(&finding.remediation, 500),
            })),
        );
    }
    let stored_scan: Option<StoredScanRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               scan_type,
               status,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
        FROM security_scan_results
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
          AND (expires_at IS NULL OR expires_at > now())
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .fetch_optional(ctx.pool)
    .await?;
    let latest_job: Option<ScanJobRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               status,
               to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
        FROM jobs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND kind = 'scan'
        ORDER BY queued_at DESC, id DESC
        LIMIT 1
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .fetch_optional(ctx.pool)
    .await?;
    if let Some(row) = &stored_scan {
        draft.add_citation(table_citation(
            ctx.workspace_id,
            ctx.revision,
            "security_scan_results",
            &row.id,
            "latest unexpired stored security scan result",
        ));
        draft.add_signal(
            "stored_security_scan",
            "available",
            None,
            json!({
                "result_id": row.id,
                "scan_type": row.scan_type,
                "status": row.status,
                "created_at": row.created_at,
                "expires_at": row.expires_at,
            }),
        );
    } else {
        draft.add_signal(
            "stored_security_scan",
            "missing",
            Some("no unexpired stored security scan result for this workspace"),
            json!({}),
        );
    }
    if let Some(job) = &latest_job {
        draft.add_citation(job_citation(
            ctx.workspace_id,
            ctx.revision,
            &job.id,
            "latest scan job for this workspace",
        ));
        draft.add_signal(
            "security_scan_job",
            "available",
            None,
            json!({"job_id": job.id, "status": job.status, "finished_at": job.finished_at}),
        );
    } else {
        draft.add_signal(
            "security_scan_job",
            "missing",
            Some("no scan job recorded for this workspace"),
            json!({}),
        );
    }
    draft.add_signal(
        "dependency_vulnerability_scan",
        "missing",
        Some("in-process rule scan does not run a dependency/CVE advisory lookup"),
        json!({}),
    );
    let scan_status = if outcome.truncated {
        "degraded"
    } else {
        "available"
    };
    draft.add_signal(
        "security_rule_scan",
        scan_status,
        outcome
            .truncated
            .then_some("scan cap reached; coverage is incomplete"),
        json!({
            "files_scanned": outcome.files_scanned,
            "files_skipped": outcome.files_skipped,
            "bytes_scanned": outcome.bytes_scanned,
            "findings_count": outcome.findings.len(),
            "truncated": outcome.truncated,
            "degraded_reasons": outcome.degraded_reasons,
            "language_counts": outcome.language_counts,
            "rules_engine": "in-process compiled regex catalog",
        }),
    );
    record_selection_signal(&mut draft, selected_len, selected_byte_count);
    draft.set_metrics(json!({
        "files_scanned": outcome.files_scanned,
        "files_skipped": outcome.files_skipped,
        "bytes_scanned": outcome.bytes_scanned,
        "findings_count": outcome.findings.len(),
        "findings_by_severity": by_severity,
        "findings_by_group": by_group,
        "truncated": outcome.truncated,
        "degraded_reasons": outcome.degraded_reasons,
        "risk_score": risk,
        "finding_grade": finding_grade,
        "hotspots": hotspots,
        "language_counts": outcome.language_counts,
        "stored_scan": stored_scan.as_ref().map(|row| json!({
            "result_id": row.id,
            "scan_type": row.scan_type,
            "status": row.status,
            "created_at": row.created_at,
            "expires_at": row.expires_at,
        })),
        "latest_scan_job": latest_job.as_ref().map(|job| json!({
            "job_id": job.id,
            "status": job.status,
            "finished_at": job.finished_at,
        })),
        "policy": "a rule match is a candidate, not proof of exploitability; a clean result is \
                   only the absence of matches for the rules that ran",
    }));
    Ok(draft.finish(ctx.tree))
}

#[derive(Debug, sqlx::FromRow)]
struct StoredScanRow {
    id: String,
    scan_type: String,
    status: String,
    created_at: String,
    expires_at: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct ScanJobRow {
    id: String,
    status: String,
    finished_at: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct JobDurationRow {
    id: String,
    kind: String,
    status: String,
    duration_ms: i64,
    finished_at: String,
}

#[allow(clippy::too_many_lines)] // reason: one complexity and job-duration aggregation with caps.
async fn collect_performance(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let facts = compute_complexity(ctx.tree, ctx.scope, ctx.max_items)?;
    let rows: Vec<JobDurationRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               kind,
               status,
               COALESCE(
                   (EXTRACT(EPOCH FROM (finished_at - started_at)) * 1000)::bigint,
                   0
               ) AS duration_ms,
               to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
        FROM jobs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
          AND status IN ('succeeded', 'failed', 'timed_out', 'cancelled', 'unsupported')
          AND started_at IS NOT NULL AND finished_at IS NOT NULL
        ORDER BY finished_at DESC, id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(i64::from(MAX_EVIDENCE_JOB_ROWS))
    .fetch_all(ctx.pool)
    .await?;
    let mut draft = base_draft(
        "insights",
        Some("performance"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic performance-adjacent facts only: static cyclomatic complexity hotspots \
         from the pinned workspace revision and historical workspace job durations. No benchmark \
         or profiler exists in this service, so no latency or throughput verdict is made. \
         Contains no generated prose, no model verdict and no generated fix.",
    );
    for finding in facts.findings {
        draft.add_finding(finding);
    }
    let mut by_kind: BTreeMap<String, (u64, i64, i64)> = BTreeMap::new();
    for row in &rows {
        let entry = by_kind.entry(row.kind.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 = if entry.0 == 1 {
            row.duration_ms
        } else {
            entry.1.min(row.duration_ms)
        };
        entry.2 = entry.2.max(row.duration_ms);
    }
    let kind_summary = by_kind
        .into_iter()
        .map(|(kind, (count, min, max))| {
            (
                kind,
                json!({"runs": count, "min_duration_ms": min, "max_duration_ms": max}),
            )
        })
        .collect::<serde_json::Map<String, Value>>();
    let cap = usize::try_from(ctx.max_items).unwrap_or(usize::MAX);
    let recent: Vec<Value> = rows
        .iter()
        .take(cap)
        .map(|row| {
            json!({
                "job_id": row.id,
                "kind": row.kind,
                "status": row.status,
                "duration_ms": row.duration_ms,
                "finished_at": row.finished_at,
            })
        })
        .collect();
    for row in rows.iter().take(cap) {
        draft.add_citation(job_citation(
            ctx.workspace_id,
            ctx.revision,
            &row.id,
            "workspace job duration sample",
        ));
    }
    draft.set_metrics(json!({
        "complexity": facts.metrics,
        "job_durations": {
            "runs": rows.len(),
            "by_kind": kind_summary,
            "recent": recent,
            "window": MAX_EVIDENCE_JOB_ROWS,
        },
    }));
    draft.add_signal(
        "complexity_hotspots",
        if facts.truncated {
            "degraded"
        } else {
            "available"
        },
        facts
            .truncated
            .then_some("complexity cap reached; some functions were not analysed"),
        json!({"threshold": COMPLEXITY_THRESHOLD}),
    );
    if rows.is_empty() {
        draft.add_signal(
            "job_durations",
            "missing",
            Some("no terminal workspace jobs with a recorded duration"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "job_durations",
            "available",
            None,
            json!({"runs": rows.len(), "window": MAX_EVIDENCE_JOB_ROWS}),
        );
    }
    draft.add_signal(
        "performance_benchmark",
        "missing",
        Some(
            "no benchmark or latency profiler exists in this service; only complexity and job \
             duration facts are reported",
        ),
        json!({}),
    );
    Ok(draft.finish(ctx.tree))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::annotations::engine::types::{DEFAULT_EVIDENCE_ITEMS, INSIGHT_TYPES};
    use crate::workspace::TreeFile;

    fn tree_of(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        tree
    }

    fn scope() -> Scope {
        Scope::default()
    }

    #[test]
    fn complexity_facts_rank_and_emit_findings() {
        let simple = "pub fn simple() -> i32 { 1 }\n";
        let mut complex = String::from("pub fn gnarly(x: i32) -> i32 {\n    let mut y = x;\n");
        for _ in 0..30 {
            complex.push_str("    if y > 0 { y -= 1; }\n");
        }
        complex.push_str("    y\n}\n");
        let tree = tree_of(&[("src/a.rs", simple), ("src/b.rs", &complex)]);
        let facts = compute_complexity(&tree, &scope(), 50).expect("complexity");
        assert_eq!(facts.metrics["files_analyzed"], 2);
        assert!(facts.metrics["functions_analyzed"].as_u64().unwrap_or(0) >= 2);
        assert!(!facts.findings.is_empty());
        assert!(
            facts
                .findings
                .iter()
                .any(|finding| finding.path.as_deref() == Some("src/b.rs"))
        );
        assert!(
            facts
                .findings
                .iter()
                .all(|finding| finding.start_line.is_some())
        );
        assert!(
            facts
                .findings
                .iter()
                .any(|finding| finding.severity != "low")
        );
    }

    #[test]
    fn complexity_respects_scope_and_caps() {
        let complex = "pub fn g(a: i32) -> i32 { if a > 0 { 1 } else { 2 } }\n";
        let tree = tree_of(&[("src/a.rs", complex), ("other/b.rs", complex)]);
        let scope = Scope {
            path_prefix: Some("src".to_owned()),
            ..Scope::default()
        };
        let facts = compute_complexity(&tree, &scope, 1).expect("complexity");
        assert_eq!(facts.metrics["files_analyzed"], 1);
        assert!(
            facts.metrics["top_functions"]
                .as_array()
                .map_or(0, Vec::len)
                <= 20
        );
    }

    #[test]
    fn complexity_rejects_bad_scope() {
        let tree = tree_of(&[("src/a.rs", "pub fn a() {}\n")]);
        let scope = Scope {
            path_prefix: Some("../escape".to_owned()),
            ..Scope::default()
        };
        assert!(compute_complexity(&tree, &scope, DEFAULT_EVIDENCE_ITEMS).is_err());
    }

    #[test]
    fn insight_type_parse_matches_closed_list() {
        for raw in INSIGHT_TYPES {
            assert!(InsightType::parse(raw).is_some(), "{raw}");
        }
        assert!(InsightType::parse("unknown").is_none());
    }

    #[test]
    fn analyses_metrics_marks_missing_reports() {
        let graph = crate::intelligence::graph::build(
            &tree_of(&[("src/a.rs", "pub fn a() {}\n")]),
            &BTreeMap::from([("src/a.rs", "pub fn a() {}\n")]),
        );
        let report = analyse(
            &graph,
            &[AnalysisKind::Cycles, AnalysisKind::Boundaries],
            &BTreeMap::from([("src/a.rs", "pub fn a() {}\n")]),
        );
        let metrics = analyses_metrics(&report);
        assert_eq!(metrics["cycles"]["computed"], true);
        assert_eq!(metrics["coupling"]["computed"], false);
    }
}
