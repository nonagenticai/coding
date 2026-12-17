//! Structural evidence collectors: similarity (deterministic duplication facts) and architecture
//! classification (structural facts plus the allowed `ArchiMate` schema; proposals are recorded as
//! annotations, never generated).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::error::AppError;
use crate::intelligence::analyses::{AnalysisKind, analyse};
use crate::intelligence::architecture;
use crate::intelligence::stats;
use crate::routes::annotations::engine::archimate;
use crate::routes::annotations::engine::bundle::{
    EvidenceContext, RawFinding, base_draft, select_scope, table_citation,
};
use crate::routes::annotations::engine::evidence_insights::{analyses_metrics, graph_facts_value};
use crate::routes::annotations::engine::store;
use crate::routes::annotations::engine::types::{
    EvidenceArchitectureClassificationRequest, EvidenceBundle, EvidenceSimilarityRequest,
};
use crate::routes::annotations::engine::validate::validate_evidence_query;
use crate::runner::duplication;
use crate::tenant::TenantId;
use crate::workspace::Tree;

/// Most files one duplication pass reads.
const MAX_DUPLICATION_INPUT_FILES: usize = 1_000;
/// Largest source file the duplication pass reads, in bytes.
const MAX_DUPLICATION_INPUT_FILE_BYTES: usize = 512 * 1024;
/// Largest total source bytes the duplication pass reads.
const MAX_DUPLICATION_INPUT_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// Deterministic structural duplication facts over the scoped workspace files.
#[derive(Debug, Clone)]
pub(crate) struct DuplicationFacts {
    pub(crate) metrics: Value,
    pub(crate) findings: Vec<RawFinding>,
    pub(crate) slices: Vec<(String, u32, u32)>,
    pub(crate) truncated: bool,
    pub(crate) available: bool,
}

/// Collect bounded duplication inputs and run the deterministic duplication engine.
///
/// # Errors
///
/// `AppError::BadRequest` when the scope prefix or globs are invalid.
#[allow(clippy::too_many_lines)] // reason: one bounded collection pass plus summary/finding projection.
pub(crate) fn compute_duplication(
    tree: &Tree,
    scope: &crate::intelligence::Scope,
    _max_items: u32,
) -> Result<DuplicationFacts, AppError> {
    let selected = select_scope(tree, scope)?;
    let files_selected = selected.len();
    let selected_bytes: usize = selected.values().map(|text| text.len()).sum();
    let mut inputs: Vec<duplication::InputFile> = Vec::new();
    let mut files_considered = 0usize;
    let mut total_bytes = 0usize;
    let mut walk_truncated = false;
    for (path, text) in &selected {
        if files_considered >= MAX_DUPLICATION_INPUT_FILES {
            walk_truncated = true;
            break;
        }
        if !duplication::supports_path(path) {
            continue;
        }
        let bytes = text.len();
        if bytes > MAX_DUPLICATION_INPUT_FILE_BYTES {
            walk_truncated = true;
            continue;
        }
        if total_bytes.saturating_add(bytes) > MAX_DUPLICATION_INPUT_TOTAL_BYTES {
            walk_truncated = true;
            break;
        }
        if text.as_bytes().contains(&0) {
            continue;
        }
        files_considered += 1;
        total_bytes += bytes;
        inputs.push(duplication::InputFile {
            path: (*path).to_owned(),
            text: (*text).to_owned(),
        });
    }
    if inputs.is_empty() {
        return Ok(DuplicationFacts {
            metrics: json!({
                "available": false,
                "files_selected": files_selected,
                "selected_bytes": selected_bytes,
                "files_considered": files_considered,
                "input_walk_truncated": walk_truncated,
                "reason": "no duplicate-analyzable source files in the requested scope",
            }),
            findings: Vec::new(),
            slices: Vec::new(),
            truncated: walk_truncated,
            available: false,
        });
    }
    let report = duplication::detect(&inputs, walk_truncated);
    let available = report.units.loc_parsed > 0;
    let truncated = walk_truncated || report.truncated;
    let mut findings = Vec::new();
    let mut slices = Vec::new();
    for cluster in &report.items {
        let severity = if cluster.lines >= 50 || cluster.locations_total >= 3 {
            "medium"
        } else {
            "low"
        };
        let locations: Vec<Value> = cluster
            .locations
            .iter()
            .take(10)
            .map(|location| {
                json!({
                    "path": location.path,
                    "start_line": location.start_line,
                    "end_line": location.end_line,
                    "symbol": location.symbol,
                })
            })
            .collect();
        for location in &cluster.locations {
            slices.push((
                location.path.clone(),
                location.start_line,
                location.end_line.max(location.start_line),
            ));
        }
        let mut finding = RawFinding::new(
            "duplication",
            format!("similarity.duplication.{}", cluster.kind),
            "duplication",
            severity,
            format!("Structural duplication cluster {}", cluster.cluster_id),
            format!(
                "{} clone ({} {}): {} lines, {} tokens, similarity {}/10000 ({}), {} locations",
                cluster.kind,
                cluster.granularity,
                cluster.language,
                cluster.lines,
                cluster.tokens,
                cluster.similarity,
                cluster.similarity_metric,
                cluster.locations_total
            ),
        )
        .with_details(json!({
            "cluster_id": cluster.cluster_id,
            "kind": cluster.kind,
            "language": cluster.language,
            "tokens": cluster.tokens,
            "lines": cluster.lines,
            "similarity": cluster.similarity,
            "similarity_metric": cluster.similarity_metric,
            "granularity": cluster.granularity,
            "locations_total": cluster.locations_total,
            "locations_omitted": cluster.locations_omitted,
            "locations": locations,
        }));
        if let Some(first) = cluster.locations.first() {
            finding = finding.at_path(
                first.path.clone(),
                Some(first.start_line),
                Some(first.end_line.max(first.start_line)),
            );
        }
        findings.push(finding);
    }
    let ratio_percent = f64::from(report.ratio_bp) / 100.0;
    let metrics = json!({
        "available": available,
        "files_selected": files_selected,
        "selected_bytes": selected_bytes,
        "files_considered": files_considered,
        "input_walk_truncated": walk_truncated,
        "engine": {
            "name": report.engine.name,
            "version": report.engine.version,
            "contract": report.engine.contract,
        },
        "files": report.files,
        "loc": report.loc,
        "clusters": report.clusters,
        "clusters_retained": report.clusters_retained,
        "clusters_omitted": report.clusters_omitted,
        "items_returned": report.items_returned,
        "items_omitted": report.items_omitted,
        "duplicated_lines": report.duplicated_lines,
        "ratio_bp": report.ratio_bp,
        "duplicated_ratio_percent": ratio_percent,
        "removable_lines": report.removable_lines,
        "removable_ratio_bp": report.removable_ratio_bp,
        "exact_normalized_duplicated_lines": report.exact_normalized_duplicated_lines,
        "exact_normalized_ratio_bp": report.exact_normalized_ratio_bp,
        "files_with_duplicates": report.files_with_duplicates,
        "by_kind": report.by_kind,
        "truncated": report.truncated,
        "complete": report.complete,
        "truncation_reasons": report.truncation_reasons,
        "coverage": report.coverage,
        "gate": report.gate,
    });
    Ok(DuplicationFacts {
        metrics,
        findings,
        slices,
        truncated,
        available,
    })
}

/// Request handler core for `POST /api/evidence/similarity`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/revision/scope/cap,
/// `workspace_not_found`/`revision_not_found` (404), and `AppError::Database`.
pub async fn similarity(
    state: &AppState,
    tenant: &TenantId,
    req: &EvidenceSimilarityRequest,
) -> Result<EvidenceBundle, AppError> {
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
    let (_meta, revision, tree) = crate::routes::annotations::engine::bundle::load_revision_tree(
        &state.pool,
        tenant.as_str(),
        &query.workspace_id,
        query.revision,
    )
    .await?;
    let scope = crate::routes::annotations::engine::bundle::scope_from_view(&query.scope);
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
    collect_similarity(&ctx)
}

pub(crate) fn collect_similarity(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let facts = compute_duplication(ctx.tree, ctx.scope, ctx.max_items)?;
    let mut draft = base_draft(
        "similarity",
        None,
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Structural code-duplication facts only (exact, normalized and near clone clusters from \
         the deterministic duplication engine over the pinned workspace revision). Semantic \
         similarity and clustering are not computed inside the service and are left to the \
         caller. Contains no generated prose, no model verdict and no generated fix.",
    );
    for finding in facts.findings {
        draft.add_finding(finding);
    }
    for (path, start, end) in &facts.slices {
        draft.add_slice(path.clone(), *start, (*end).max(*start));
    }
    draft.set_metrics(json!({
        "duplication": facts.metrics,
        "semantic_clustering": {
            "computed": false,
            "reason": "semantic similarity is left to the caller; only structural duplication \
                       facts are returned"
        },
    }));
    let status = if !facts.available {
        "missing"
    } else if facts.truncated {
        "degraded"
    } else {
        "available"
    };
    let reason = if !facts.available {
        Some("no duplicate-analyzable source files in the requested scope")
    } else if facts.truncated {
        Some("duplication cap or input cap reached; reported cluster list may be incomplete")
    } else {
        None
    };
    draft.add_signal(
        "structural_duplication",
        status,
        reason,
        json!({
            "available": facts.available,
            "truncated": facts.truncated,
            "files_selected": facts.metrics["files_selected"],
            "files_considered": facts.metrics["files_considered"],
        }),
    );
    draft.add_signal(
        "semantic_similarity",
        "missing",
        Some(
            "semantic clustering/embedding is not computed inside the service; only structural \
             duplication facts are returned",
        ),
        json!({"left_to_caller": true}),
    );
    Ok(draft.finish(ctx.tree))
}

/// Request handler core for `POST /api/evidence/architecture_classification`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/revision/scope/cap,
/// `workspace_not_found`/`revision_not_found` (404), and `AppError::Database`.
pub async fn architecture_classification(
    state: &AppState,
    tenant: &TenantId,
    req: &EvidenceArchitectureClassificationRequest,
) -> Result<EvidenceBundle, AppError> {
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
    let (_meta, revision, tree) = crate::routes::annotations::engine::bundle::load_revision_tree(
        &state.pool,
        tenant.as_str(),
        &query.workspace_id,
        query.revision,
    )
    .await?;
    let scope = crate::routes::annotations::engine::bundle::scope_from_view(&query.scope);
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
    collect_architecture_classification(&ctx).await
}

fn bounded_values<T: Serialize>(items: &[T], cap: usize) -> (Vec<Value>, bool) {
    let truncated = items.len() > cap;
    let values = items
        .iter()
        .take(cap)
        .map(|item| serde_json::to_value(item).unwrap_or(Value::Null))
        .collect();
    (values, truncated)
}

#[allow(clippy::too_many_lines)] // reason: one architecture classification bundle assembly.
async fn collect_architecture_classification(
    ctx: &EvidenceContext<'_>,
) -> Result<EvidenceBundle, AppError> {
    let selected = select_scope(ctx.tree, ctx.scope)?;
    let graph = crate::intelligence::graph::build(ctx.tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let bundle = architecture::build(&graph, &files);
    let stats_report = stats::compute(&graph);
    let kinds = [
        AnalysisKind::Cycles,
        AnalysisKind::Coupling,
        AnalysisKind::Routes,
        AnalysisKind::DeadCode,
        AnalysisKind::Boundaries,
    ];
    let analyses = analyse(&graph, &kinds, &files);
    let cap = usize::try_from(ctx.max_items).unwrap_or(usize::MAX);
    let (components, components_truncated) = bounded_values(&bundle.components, cap);
    let (interfaces, interfaces_truncated) = bounded_values(&bundle.interfaces, cap);
    let (data_entities, data_entities_truncated) = bounded_values(&bundle.data, cap);
    let (external_dependencies, external_truncated) =
        bounded_values(&bundle.external_dependencies, cap);
    let (integrations, integrations_truncated) = bounded_values(&bundle.integrations, cap);
    let (entrypoints, entrypoints_truncated) = bounded_values(&bundle.entrypoints, cap);
    let (dependency_edges, edges_truncated) = bounded_values(&bundle.dependency_edges, cap);
    let proposals = store::active_proposals_for_revision(
        ctx.pool,
        ctx.tenant,
        ctx.workspace_id,
        ctx.revision,
        ctx.max_items,
    )
    .await?;
    let proposals_total = proposals.len();
    let proposal_summaries: Vec<Value> = proposals
        .iter()
        .map(|annotation| {
            let elements = annotation.content.get("elements").and_then(Value::as_array);
            let relationship_count = annotation
                .content
                .get("relationships")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let mut types = BTreeSet::new();
            if let Some(elements) = elements {
                for element in elements {
                    if let Some(kind) = element.get("archimate_type").and_then(Value::as_str) {
                        types.insert(kind.to_owned());
                    }
                }
            }
            json!({
                "id": annotation.id,
                "title": annotation.title,
                "author": annotation.author,
                "source": annotation.source,
                "created_at": annotation.created_at,
                "element_count": elements.map_or(0, Vec::len),
                "element_types": types.into_iter().collect::<Vec<_>>(),
                "relationship_count": relationship_count,
            })
        })
        .collect();
    let mut draft = base_draft(
        "architecture_classification",
        None,
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic structural facts from the pinned workspace revision plus the closed \
         ArchiMate 3.2 layer/type schema. Classification proposals are not generated: callers \
         may record them as annotations of kind `proposal`, and every proposal is validated \
         against the allowed ArchiMate element and relationship types. Contains no generated \
         prose, no model verdict and no generated fix.",
    );
    draft.set_graph_facts(graph_facts_value(&graph, &stats_report));
    draft.set_metrics(json!({
        "archimate_schema": archimate::schema(),
        "structural_facts": {
            "architecture_schema": bundle.schema,
            "architecture_digest": bundle.digest,
            "components": components,
            "components_total": bundle.components.len(),
            "components_truncated": components_truncated,
            "interfaces": interfaces,
            "interfaces_total": bundle.interfaces.len(),
            "interfaces_truncated": interfaces_truncated,
            "data_entities": data_entities,
            "data_entities_total": bundle.data.len(),
            "data_entities_truncated": data_entities_truncated,
            "external_dependencies": external_dependencies,
            "external_dependencies_total": bundle.external_dependencies.len(),
            "external_dependencies_truncated": external_truncated,
            "integrations": integrations,
            "integrations_total": bundle.integrations.len(),
            "integrations_truncated": integrations_truncated,
            "entrypoints": entrypoints,
            "entrypoints_total": bundle.entrypoints.len(),
            "entrypoints_truncated": entrypoints_truncated,
            "dependency_edges": dependency_edges,
            "dependency_edges_total": bundle.dependency_edges.len(),
            "dependency_edges_truncated": edges_truncated,
            "analyses": analyses_metrics(&analyses),
        },
        "proposal_recording": {
            "endpoints": ["/api/annotations/create", "/api/annotations/supersede"],
            "kind": "proposal",
            "note": "proposals are recorded by callers as annotations; this bundle does not \
                     generate a classification verdict",
        },
        "existing_proposals": proposal_summaries,
        "existing_proposals_total": proposals_total,
        "existing_proposals_truncated": proposals_total >= cap && cap > 0,
    }));
    for proposal in &proposals {
        draft.add_citation(table_citation(
            ctx.workspace_id,
            ctx.revision,
            "annotations",
            &proposal.id,
            "active ArchiMate classification proposal recorded for this revision",
        ));
    }
    for entrypoint in bundle.entrypoints.iter().take(cap.min(20)) {
        draft.add_slice(
            entrypoint.file.clone(),
            entrypoint.line.max(1),
            entrypoint.line.max(1).saturating_add(2),
        );
    }
    for interface in bundle.interfaces.iter().take(cap.min(20)) {
        draft.add_slice(
            interface.file.clone(),
            interface.line.max(1),
            interface.line.max(1).saturating_add(2),
        );
    }
    let graph_truncated = graph.truncated || analyses.truncated || stats_report.truncated;
    draft.add_signal(
        "structural_facts",
        if graph_truncated {
            "degraded"
        } else {
            "available"
        },
        graph_truncated.then_some("graph or analysis cap truncated structural facts"),
        json!({
            "architecture_digest": bundle.digest,
            "graph_truncated": graph.truncated,
            "analyses_truncated": analyses.truncated,
            "stats_truncated": stats_report.truncated,
        }),
    );
    draft.add_signal(
        "archimate_schema",
        "available",
        None,
        json!({
            "version": archimate::ARCHIMATE_VERSION,
            "layers": archimate::ARCHIMATE_LAYERS.len(),
            "relationship_types": archimate::ARCHIMATE_RELATIONSHIP_TYPES.len(),
        }),
    );
    draft.add_signal(
        "classification_generation",
        "missing",
        Some(
            "classification is not generated; record a proposal via POST /api/annotations/create \
             or /api/annotations/supersede with kind=proposal",
        ),
        json!({"recorded_proposals": proposals_total}),
    );
    Ok(draft.finish(ctx.tree))
}
