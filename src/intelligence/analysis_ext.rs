//! Deterministic analyze-family extensions over a workspace tree: API surface, data tables and
//! models, entrypoints, service graph, call graph and documentation generation.
//!
//! Every document is pure over the selected tree and the code graph, carries its schema id,
//! declares `truncated`, and reuses the graph/architecture/analyses extraction rather than
//! inventing a parallel parser.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::workspace::Tree;

use super::analyses::{AnalysisKind, analyse};
use super::architecture::{ArchitectureBundle, DataColumn};
use super::graph::parse_sql_tables;
use super::stats::{GraphStatsReport, compute as stats_compute};
use super::{Confidence, EdgeKind, Graph, NodeKind, Scope, digest_value, graph, truncate};

/// Schema identifier of the API surface document.
pub const API_SURFACE_SCHEMA: &str = "coding.api_surface/1";
/// Schema identifier of the data models document.
pub const DATA_MODELS_SCHEMA: &str = "coding.data_models/1";
/// Schema identifier of the entrypoints document.
pub const ENTRYPOINTS_SCHEMA: &str = "coding.entrypoints/1";
/// Schema identifier of the service graph document.
pub const SERVICE_GRAPH_SCHEMA: &str = "coding.service_graph/1";
/// Schema identifier of the call graph document.
pub const CALL_GRAPH_SCHEMA: &str = "coding.call_graph/1";
/// Schema identifier of the generated documentation document.
pub const DOCS_SCHEMA: &str = "coding.documentation/1";

/// The most API routes one report lists.
pub const MAX_API_ROUTES: usize = 2_000;
/// The most SQL tables one data-models report lists.
pub const MAX_DATA_TABLES: usize = 500;
/// The most model symbols one data-models report lists.
pub const MAX_DATA_MODELS: usize = 1_000;
/// The most entrypoints one report lists.
pub const MAX_ENTRYPOINTS: usize = 1_000;
/// The most service nodes one service graph lists.
pub const MAX_SERVICE_NODES: usize = 500;
/// The most service edges one service graph lists.
pub const MAX_SERVICE_EDGES: usize = 2_000;
/// The most symbol nodes one call graph lists.
pub const MAX_CALL_NODES: usize = 2_000;
/// The most call edges one call graph lists.
pub const MAX_CALL_EDGES: usize = 10_000;
/// The largest generated markdown document, in bytes.
pub const MAX_DOC_MARKDOWN_BYTES: usize = 128 * 1024;

/// One handler symbol referenced by an API route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiHandler {
    /// Graph symbol node id.
    pub id: String,
    /// Symbol name.
    pub name: String,
    /// Qualified symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    /// Workspace-relative file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Bounded signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// One API route with its source anchor, component and resolved handler symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRoute {
    /// HTTP method.
    pub method: String,
    /// Route path.
    pub route: String,
    /// Extracting framework family.
    pub framework: String,
    /// Handler name as written in the route registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// Resolved handler symbol id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_id: Option<String>,
    /// Resolved handler symbol summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_symbol: Option<ApiHandler>,
    /// Workspace-relative source file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Owning module/component id, when the file belongs to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
}

/// The API surface report extracted from source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiSurfaceReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Routes sorted by (route, method, file), bounded by [`MAX_API_ROUTES`].
    pub routes: Vec<ApiRoute>,
    /// Total route facts found before the cap.
    pub routes_total: u64,
    /// Route counts by HTTP method.
    pub by_method: BTreeMap<String, u64>,
    /// Route counts by framework.
    pub by_framework: BTreeMap<String, u64>,
    /// Whether the graph or a route cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// One SQL table in the data-models report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataTable {
    /// Stable table id (`table:<name>`).
    pub id: String,
    /// Table name.
    pub name: String,
    /// Columns parsed from the SQL migration.
    pub columns: Vec<DataColumn>,
    /// Workspace-relative file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
}

/// One model-like symbol (struct, class, interface, type) with an inferred table match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataModel {
    /// Graph symbol node id.
    pub id: String,
    /// Symbol name.
    pub name: String,
    /// Qualified symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    /// Symbol kind from the outline.
    pub kind: String,
    /// Workspace-relative file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Bounded signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Inferred SQL table name, by exact or simple plural/singular name match only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// How the table match was inferred (`exact` or `plural`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_match: Option<String>,
}

/// The data tables and models report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataModelsReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// SQL tables from migration files (`CREATE TABLE`), bounded.
    pub tables: Vec<DataTable>,
    /// Model-like symbols from the graph, bounded.
    pub models: Vec<DataModel>,
    /// Total tables found before the cap.
    pub tables_total: u64,
    /// Total model symbols found before the cap.
    pub models_total: u64,
    /// Whether the graph or a cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// One runtime entrypoint: an HTTP route or a `main` symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrypointFact {
    /// Stable id.
    pub id: String,
    /// `route` or `main`.
    pub kind: String,
    /// Display name.
    pub name: String,
    /// HTTP method for routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Route path for routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Handler name for routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// Workspace-relative file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Owning component id, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
}

/// The entrypoints report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrypointsReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Entrypoints bounded by [`MAX_ENTRYPOINTS`].
    pub entrypoints: Vec<EntrypointFact>,
    /// Total entrypoints found before the cap.
    pub total: u64,
    /// Whether the graph or a cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// One node of the service graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceNode {
    /// Component/module id.
    pub id: String,
    /// Component name.
    pub name: String,
    /// Component kind (`component` or `directory`).
    pub kind: String,
    /// Relative directory path.
    pub path: String,
    /// Languages present.
    pub languages: Vec<String>,
    /// File count in the component.
    pub files: u64,
    /// Symbol count in the component.
    pub symbols: u64,
    /// HTTP interface count owned by the component.
    pub interfaces: u64,
}

/// One service-to-service relation edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEdge {
    /// Source component id.
    pub from: String,
    /// Target component id.
    pub to: String,
    /// `imports` or `calls`.
    pub kind: String,
    /// Number of underlying graph edges aggregated into this relation.
    pub weight: u64,
}

/// The component-level service graph report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceGraphReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Components, bounded by [`MAX_SERVICE_NODES`].
    pub nodes: Vec<ServiceNode>,
    /// Aggregated import and call relations, bounded by [`MAX_SERVICE_EDGES`].
    pub edges: Vec<ServiceEdge>,
    /// Total components found before the cap.
    pub nodes_total: u64,
    /// Total relations found before the cap.
    pub edges_total: u64,
    /// Whether the graph or a cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// One node of the symbol call graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallNode {
    /// Graph symbol node id.
    pub id: String,
    /// Symbol name.
    pub name: String,
    /// Qualified symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    /// `symbol` or `test`.
    pub kind: String,
    /// Workspace-relative file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// One call edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEdge {
    /// Caller symbol node id.
    pub from: String,
    /// Callee symbol node id.
    pub to: String,
    /// Edge confidence (`resolved`, `syntactic` or `candidate`).
    pub confidence: String,
    /// Source file, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Source line, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// The call graph report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Symbol nodes, bounded by [`MAX_CALL_NODES`].
    pub nodes: Vec<CallNode>,
    /// Call edges, bounded by [`MAX_CALL_EDGES`].
    pub edges: Vec<CallEdge>,
    /// Total symbol nodes found before the cap.
    pub nodes_total: u64,
    /// Total call edges found before the cap.
    pub edges_total: u64,
    /// Whether the graph or a cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// Supported documentation output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocsFormat {
    /// Deterministic markdown.
    Markdown,
    /// Deterministic structured JSON.
    Json,
}

impl DocsFormat {
    /// Wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Self::Markdown,
            "json" => Self::Json,
            _ => return None,
        })
    }
}

/// Structured JSON documentation content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocsJson {
    /// Document title.
    pub title: String,
    /// Architecture bundle (components, interfaces, data, entrypoints, rules).
    pub architecture: ArchitectureBundle,
    /// API surface extracted from source.
    pub api_surface: ApiSurfaceReport,
    /// Bounded graph statistics and approximate centrality.
    pub stats: GraphStatsReport,
}

/// The documentation generation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentationReport {
    /// Document schema id.
    pub schema: String,
    /// Output format.
    pub format: String,
    /// Document title.
    pub title: String,
    /// Markdown content (markdown format only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    /// Structured content (json format only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<DocsJson>,
    /// Whether the output was truncated at [`MAX_DOC_MARKDOWN_BYTES`].
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

fn selected_files<'a>(
    tree: &'a Tree,
    scope: &Scope,
) -> Result<(BTreeMap<&'a str, &'a str>, Graph), String> {
    let selected = scope.select(tree)?;
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let built = graph::build(tree, &files);
    Ok((files, built))
}

fn module_of_files(graph_doc: &Graph) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for edge in &graph_doc.edges {
        if edge.kind == EdgeKind::Contains
            && edge.from.starts_with("module:")
            && edge.to.starts_with("file:")
            && let Some(file) = edge.to.strip_prefix("file:")
        {
            map.insert(file.to_owned(), edge.from.clone());
        }
    }
    map
}

/// Build the API surface report from an already-built graph.
#[must_use]
pub fn api_surface(graph_doc: &Graph, files: &BTreeMap<&str, &str>) -> ApiSurfaceReport {
    let route_facts = analyse(graph_doc, &[AnalysisKind::Routes], files)
        .routes
        .unwrap_or_default();
    let module_of = module_of_files(graph_doc);
    let nodes_by_id: BTreeMap<&str, &super::GraphNode> = graph_doc
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let total = route_facts.len();
    let mut by_method: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_framework: BTreeMap<String, u64> = BTreeMap::new();
    for route in &route_facts {
        *by_method.entry(route.method.clone()).or_insert(0) += 1;
        *by_framework.entry(route.framework.clone()).or_insert(0) += 1;
    }
    let mut routes: Vec<ApiRoute> = route_facts
        .into_iter()
        .take(MAX_API_ROUTES)
        .map(|fact| {
            let handler_symbol = fact.handler_id.as_deref().and_then(|id| {
                nodes_by_id.get(id).map(|node| ApiHandler {
                    id: node.id.clone(),
                    name: node.name.clone(),
                    qualified: node.qualified.clone(),
                    file: node.path.clone().unwrap_or_default(),
                    line: node.start_line.unwrap_or(0),
                    signature: node.signature.clone(),
                })
            });
            ApiRoute {
                method: fact.method,
                route: fact.route,
                framework: fact.framework,
                handler: fact.handler,
                handler_id: fact.handler_id,
                handler_symbol,
                component: module_of.get(&fact.file).cloned(),
                file: fact.file,
                line: fact.line,
            }
        })
        .collect();
    routes.sort_by(|a, b| {
        (a.route.as_str(), a.method.as_str(), a.file.as_str(), a.line).cmp(&(
            b.route.as_str(),
            b.method.as_str(),
            b.file.as_str(),
            b.line,
        ))
    });
    let mut report = ApiSurfaceReport {
        schema: API_SURFACE_SCHEMA.to_owned(),
        method: "graph_route_nodes_with_resolved_handler_symbols".to_owned(),
        routes,
        routes_total: u64::try_from(total).unwrap_or(u64::MAX),
        by_method,
        by_framework,
        truncated: graph_doc.truncated || total > MAX_API_ROUTES,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

/// Build the API surface report for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
pub fn api_surface_document(tree: &Tree, scope: &Scope) -> Result<ApiSurfaceReport, String> {
    let (files, graph_doc) = selected_files(tree, scope)?;
    Ok(api_surface(&graph_doc, &files))
}

/// Build the data tables and models report from an already-built graph.
#[must_use]
pub fn data_models(graph_doc: &Graph, files: &BTreeMap<&str, &str>) -> DataModelsReport {
    let mut tables: Vec<DataTable> = Vec::new();
    let mut tables_total = 0u64;
    for (path, text) in files {
        if !super::has_extension(path, "sql") {
            continue;
        }
        for table in parse_sql_tables(path, text) {
            tables_total += 1;
            if tables.len() < MAX_DATA_TABLES {
                tables.push(DataTable {
                    id: format!("table:{}", table.name),
                    name: table.name,
                    columns: table
                        .columns
                        .into_iter()
                        .map(|column| DataColumn {
                            name: column.name,
                            type_hint: column.type_hint,
                        })
                        .collect(),
                    file: (*path).to_owned(),
                    line: table.line,
                });
            }
        }
    }
    tables.sort_by(|a, b| {
        (a.name.as_str(), a.file.as_str(), a.line).cmp(&(b.name.as_str(), b.file.as_str(), b.line))
    });

    let mut models: Vec<DataModel> = Vec::new();
    let mut models_total = 0u64;
    for node in &graph_doc.nodes {
        if !matches!(node.kind, NodeKind::Symbol | NodeKind::Test) {
            continue;
        }
        let kind = node
            .attrs
            .get("symbol_kind")
            .map_or("symbol", String::as_str);
        if !matches!(
            kind,
            "struct" | "class" | "interface" | "type" | "enum" | "union"
        ) {
            continue;
        }
        models_total += 1;
        if models.len() >= MAX_DATA_MODELS {
            continue;
        }
        let (table, table_match) = infer_table(&node.name, &tables);
        models.push(DataModel {
            id: node.id.clone(),
            name: node.name.clone(),
            qualified: node.qualified.clone(),
            kind: kind.to_owned(),
            file: node.path.clone().unwrap_or_default(),
            line: node.start_line.unwrap_or(0),
            signature: node.signature.clone(),
            table,
            table_match,
        });
    }
    models.sort_by(|a, b| {
        (a.file.as_str(), a.line, a.id.as_str()).cmp(&(b.file.as_str(), b.line, b.id.as_str()))
    });
    let mut report = DataModelsReport {
        schema: DATA_MODELS_SCHEMA.to_owned(),
        method: "sql_create_table_parse_plus_model_symbol_name_match".to_owned(),
        tables,
        models,
        tables_total,
        models_total,
        truncated: graph_doc.truncated
            || tables_total > u64::try_from(MAX_DATA_TABLES).unwrap_or(u64::MAX)
            || models_total > u64::try_from(MAX_DATA_MODELS).unwrap_or(u64::MAX),
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn normalize_model_name(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn singularize(name: &str) -> String {
    if let Some(stem) = name.strip_suffix("ies")
        && name.len() > 3
    {
        return format!("{stem}y");
    }
    if let Some(stem) = name.strip_suffix("es")
        && name.len() > 4
        && (stem.ends_with('s') || stem.ends_with('x') || stem.ends_with('z'))
    {
        return stem.to_owned();
    }
    if let Some(stem) = name.strip_suffix('s')
        && name.len() > 3
        && !stem.ends_with('s')
    {
        return stem.to_owned();
    }
    name.to_owned()
}

fn infer_table(model_name: &str, tables: &[DataTable]) -> (Option<String>, Option<String>) {
    let model = normalize_model_name(model_name);
    if model.is_empty() {
        return (None, None);
    }
    for table in tables {
        let normalized = normalize_model_name(&table.name);
        if normalized == model {
            return (Some(table.name.clone()), Some("exact".to_owned()));
        }
    }
    for table in tables {
        let normalized = normalize_model_name(&table.name);
        if singularize(&normalized) == model || singularize(&model) == normalized {
            return (Some(table.name.clone()), Some("plural".to_owned()));
        }
    }
    (None, None)
}

/// Build the data tables and models report for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
pub fn data_models_document(tree: &Tree, scope: &Scope) -> Result<DataModelsReport, String> {
    let (files, graph_doc) = selected_files(tree, scope)?;
    Ok(data_models(&graph_doc, &files))
}

/// Build the entrypoints report from an already-built graph.
#[must_use]
pub fn entrypoints(graph_doc: &Graph, files: &BTreeMap<&str, &str>) -> EntrypointsReport {
    let module_of = module_of_files(graph_doc);
    let route_facts = analyse(graph_doc, &[AnalysisKind::Routes], files)
        .routes
        .unwrap_or_default();
    let mut facts: Vec<EntrypointFact> = Vec::new();
    for route in route_facts {
        facts.push(EntrypointFact {
            id: format!("route:{}:{}", route.method, route.route),
            kind: "route".to_owned(),
            name: format!("{} {}", route.method, route.route),
            method: Some(route.method),
            route: Some(route.route),
            handler: route.handler,
            component: module_of.get(&route.file).cloned(),
            file: route.file,
            line: route.line,
        });
    }
    for node in &graph_doc.nodes {
        if node.kind == NodeKind::Symbol
            && (node.name == "main" || node.qualified.as_deref() == Some("main"))
        {
            facts.push(EntrypointFact {
                id: format!("entrypoint:{}", node.id),
                kind: "main".to_owned(),
                name: node.qualified.clone().unwrap_or_else(|| node.name.clone()),
                method: None,
                route: None,
                handler: None,
                component: node
                    .path
                    .as_deref()
                    .and_then(|path| module_of.get(path).cloned()),
                file: node.path.clone().unwrap_or_default(),
                line: node.start_line.unwrap_or(0),
            });
        }
    }
    facts.sort_by(|a, b| {
        (a.kind.as_str(), a.file.as_str(), a.line, a.id.as_str()).cmp(&(
            b.kind.as_str(),
            b.file.as_str(),
            b.line,
            b.id.as_str(),
        ))
    });
    facts.dedup_by(|a, b| a.id == b.id);
    let total = facts.len();
    facts.truncate(MAX_ENTRYPOINTS);
    let mut report = EntrypointsReport {
        schema: ENTRYPOINTS_SCHEMA.to_owned(),
        method: "graph_route_nodes_plus_main_symbols".to_owned(),
        entrypoints: facts,
        total: u64::try_from(total).unwrap_or(u64::MAX),
        truncated: graph_doc.truncated || total > MAX_ENTRYPOINTS,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

/// Build the entrypoints report for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
pub fn entrypoints_document(tree: &Tree, scope: &Scope) -> Result<EntrypointsReport, String> {
    let (files, graph_doc) = selected_files(tree, scope)?;
    Ok(entrypoints(&graph_doc, &files))
}

/// Build the component-level service graph for an already-built graph.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one component aggregation pass over graph edges.
pub fn service_graph(graph_doc: &Graph, files: &BTreeMap<&str, &str>) -> ServiceGraphReport {
    let bundle = super::architecture::build(graph_doc, files);
    let module_of = module_of_files(graph_doc);
    let mut interface_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for interface in &bundle.interfaces {
        if let Some(component) = &interface.component {
            *interface_counts.entry(component.as_str()).or_insert(0) += 1;
        }
    }
    let nodes_total = bundle.components.len();
    let mut nodes: Vec<ServiceNode> = bundle
        .components
        .iter()
        .take(MAX_SERVICE_NODES)
        .map(|component| ServiceNode {
            id: component.id.clone(),
            name: component.name.clone(),
            kind: component.kind.clone(),
            path: component.path.clone(),
            languages: component.languages.clone(),
            files: u64::try_from(component.files).unwrap_or(u64::MAX),
            symbols: u64::try_from(component.symbols).unwrap_or(u64::MAX),
            interfaces: interface_counts
                .get(component.id.as_str())
                .copied()
                .unwrap_or(0),
        })
        .collect();
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let kept_nodes: BTreeSet<String> = nodes.iter().map(|node| node.id.clone()).collect();

    let mut aggregated: BTreeMap<(String, String, &'static str), u64> = BTreeMap::new();
    let node_module: BTreeMap<&str, String> = graph_doc
        .nodes
        .iter()
        .filter_map(|node| {
            let path = node.path.as_deref()?;
            let module = module_of.get(path)?;
            Some((node.id.as_str(), module.clone()))
        })
        .collect();
    for edge in &graph_doc.edges {
        match edge.kind {
            EdgeKind::Imports => {
                let (Some(from_file), Some(to_file)) = (
                    edge.from.strip_prefix("file:"),
                    edge.to.strip_prefix("file:"),
                ) else {
                    continue;
                };
                let (Some(from_module), Some(to_module)) =
                    (module_of.get(from_file), module_of.get(to_file))
                else {
                    continue;
                };
                if from_module == to_module
                    || !kept_nodes.contains(from_module)
                    || !kept_nodes.contains(to_module)
                {
                    continue;
                }
                *aggregated
                    .entry((from_module.clone(), to_module.clone(), "imports"))
                    .or_insert(0) += 1;
            }
            EdgeKind::Calls => {
                let (Some(from_module), Some(to_module)) = (
                    node_module.get(edge.from.as_str()),
                    node_module.get(edge.to.as_str()),
                ) else {
                    continue;
                };
                if from_module == to_module
                    || !kept_nodes.contains(from_module)
                    || !kept_nodes.contains(to_module)
                {
                    continue;
                }
                *aggregated
                    .entry((from_module.clone(), to_module.clone(), "calls"))
                    .or_insert(0) += 1;
            }
            _ => {}
        }
    }
    let edges_total = aggregated.len();
    let mut edges: Vec<ServiceEdge> = aggregated
        .into_iter()
        .map(|((from, to, kind), weight)| ServiceEdge {
            from,
            to,
            kind: kind.to_owned(),
            weight,
        })
        .collect();
    edges.sort_by(|a, b| {
        (a.from.as_str(), a.to.as_str(), a.kind.as_str()).cmp(&(
            b.from.as_str(),
            b.to.as_str(),
            b.kind.as_str(),
        ))
    });
    edges.truncate(MAX_SERVICE_EDGES);
    let mut report = ServiceGraphReport {
        schema: SERVICE_GRAPH_SCHEMA.to_owned(),
        method: "architecture_components_with_aggregated_import_and_call_edges".to_owned(),
        nodes,
        edges,
        nodes_total: u64::try_from(nodes_total).unwrap_or(u64::MAX),
        edges_total: u64::try_from(edges_total).unwrap_or(u64::MAX),
        truncated: graph_doc.truncated
            || nodes_total > MAX_SERVICE_NODES
            || edges_total > MAX_SERVICE_EDGES,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

/// Build the service graph for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
pub fn service_graph_document(tree: &Tree, scope: &Scope) -> Result<ServiceGraphReport, String> {
    let (files, graph_doc) = selected_files(tree, scope)?;
    Ok(service_graph(&graph_doc, &files))
}

/// Build the call graph report from an already-built graph.
#[must_use]
pub fn call_graph(graph_doc: &Graph) -> CallGraphReport {
    let symbol_nodes: Vec<&super::GraphNode> = graph_doc
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, NodeKind::Symbol | NodeKind::Test))
        .collect();
    let nodes_total = symbol_nodes.len();
    let kept: BTreeSet<&str> = symbol_nodes
        .iter()
        .take(MAX_CALL_NODES)
        .map(|node| node.id.as_str())
        .collect();
    let nodes: Vec<CallNode> = symbol_nodes
        .iter()
        .take(MAX_CALL_NODES)
        .map(|node| CallNode {
            id: node.id.clone(),
            name: node.name.clone(),
            qualified: node.qualified.clone(),
            kind: node.kind.as_str().to_owned(),
            file: node.path.clone(),
            line: node.start_line,
        })
        .collect();
    let mut edges: Vec<CallEdge> = graph_doc
        .edges
        .iter()
        .filter(|edge| {
            edge.kind == EdgeKind::Calls
                && kept.contains(edge.from.as_str())
                && kept.contains(edge.to.as_str())
        })
        .map(|edge| CallEdge {
            from: edge.from.clone(),
            to: edge.to.clone(),
            confidence: confidence_str(edge.confidence).to_owned(),
            file: edge.path.clone(),
            line: edge.line,
        })
        .collect();
    let edges_total = edges.len();
    edges.sort_by(|a, b| {
        (a.from.as_str(), a.to.as_str(), a.file.as_deref(), a.line).cmp(&(
            b.from.as_str(),
            b.to.as_str(),
            b.file.as_deref(),
            b.line,
        ))
    });
    edges.dedup_by(|a, b| a.from == b.from && a.to == b.to && a.file == b.file && a.line == b.line);
    edges.truncate(MAX_CALL_EDGES);
    let mut report = CallGraphReport {
        schema: CALL_GRAPH_SCHEMA.to_owned(),
        method: "graph_calls_edges_between_symbol_nodes".to_owned(),
        nodes,
        edges,
        nodes_total: u64::try_from(nodes_total).unwrap_or(u64::MAX),
        edges_total: u64::try_from(edges_total).unwrap_or(u64::MAX),
        truncated: graph_doc.truncated
            || nodes_total > MAX_CALL_NODES
            || edges_total > MAX_CALL_EDGES,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn confidence_str(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Resolved => "resolved",
        Confidence::Syntactic => "syntactic",
        Confidence::Candidate => "candidate",
    }
}

/// Build the call graph for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
pub fn call_graph_document(tree: &Tree, scope: &Scope) -> Result<CallGraphReport, String> {
    let (_files, graph_doc) = selected_files(tree, scope)?;
    Ok(call_graph(&graph_doc))
}

/// Generate deterministic documentation (markdown or JSON) from the graph and symbols.
///
/// # Errors
///
/// A message when the scope's globs are invalid.
#[allow(clippy::too_many_lines)] // reason: one deterministic markdown renderer with fixed sections.
pub fn docs_document(
    tree: &Tree,
    scope: &Scope,
    format: DocsFormat,
    title: Option<&str>,
) -> Result<DocumentationReport, String> {
    let (files, graph_doc) = selected_files(tree, scope)?;
    let title = title
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || "Project documentation".to_owned(),
            |value| truncate(value, 200),
        );
    let bundle = super::architecture::build(&graph_doc, &files);
    let surface = api_surface(&graph_doc, &files);
    let stats = stats_compute(&graph_doc);
    let mut truncated = graph_doc.truncated || surface.truncated || stats.truncated;
    match format {
        DocsFormat::Json => {
            let document = DocsJson {
                title: title.clone(),
                architecture: bundle,
                api_surface: surface,
                stats,
            };
            let mut report = DocumentationReport {
                schema: DOCS_SCHEMA.to_owned(),
                format: format.as_str().to_owned(),
                title,
                markdown: None,
                json: Some(document),
                truncated,
                digest: String::new(),
            };
            if let Ok(digest) = digest_value(&report) {
                report.digest = digest;
            }
            Ok(report)
        }
        DocsFormat::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "# {title}\n");
            let _ = writeln!(
                out,
                "Generated deterministically from the static code graph. No code was executed, \
                 no model was called, and the document is a snapshot of the selected files.\n"
            );
            let _ = writeln!(out, "## Overview\n");
            let _ = writeln!(out, "- Files parsed: {}", graph_doc.files_parsed);
            let _ = writeln!(out, "- Files skipped: {}", graph_doc.files_skipped);
            let _ = writeln!(out, "- Graph nodes: {}", stats.nodes);
            let _ = writeln!(out, "- Graph edges: {}", stats.edges);
            let _ = writeln!(out, "- Truncated: {truncated}");
            if !graph_doc.unsupported.is_empty() {
                let _ = writeln!(out, "- Unsupported files: {}", graph_doc.unsupported.len());
            }
            let _ = writeln!(out);

            let mut languages: BTreeMap<String, u64> = BTreeMap::new();
            for node in &graph_doc.nodes {
                if node.kind == NodeKind::File
                    && let Some(language) = &node.language
                {
                    *languages.entry(language.clone()).or_insert(0) += 1;
                }
            }
            if !languages.is_empty() {
                let _ = writeln!(out, "## Languages\n");
                for (language, count) in &languages {
                    let _ = writeln!(out, "- {language}: {count} files");
                }
                let _ = writeln!(out);
            }

            if !bundle.components.is_empty() {
                let _ = writeln!(out, "## Components\n");
                let _ = writeln!(
                    out,
                    "| Component | Kind | Path | Files | Symbols | Languages |"
                );
                let _ = writeln!(out, "|---|---|---|---|---|---|");
                for component in &bundle.components {
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} | {} | {} | {} |",
                        md_escape(&component.name),
                        md_escape(&component.kind),
                        md_escape(&component.path),
                        component.files,
                        component.symbols,
                        md_escape(&component.languages.join(", "))
                    );
                }
                let _ = writeln!(out);
            }

            if !surface.routes.is_empty() {
                let _ = writeln!(out, "## API surface\n");
                for route in &surface.routes {
                    let handler = route
                        .handler
                        .as_deref()
                        .map_or_else(String::new, |name| format!(" — `{name}`"));
                    let _ = writeln!(
                        out,
                        "- `{} {}`{} ({}, line {}){}",
                        route.method,
                        route.route,
                        handler,
                        route.file,
                        route.line,
                        route
                            .component
                            .as_deref()
                            .map_or_else(String::new, |component| format!(" [{component}]"))
                    );
                }
                let _ = writeln!(out);
            }

            if !bundle.data.is_empty() {
                let _ = writeln!(out, "## Data tables\n");
                for table in &bundle.data {
                    let columns = table
                        .columns
                        .iter()
                        .map(|column| format!("{} {}", column.name, column.type_hint))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = writeln!(
                        out,
                        "- `{}` ({}:{}): {}",
                        table.name,
                        table.file,
                        table.line,
                        md_escape(&columns)
                    );
                }
                let _ = writeln!(out);
            }

            if !bundle.entrypoints.is_empty() {
                let _ = writeln!(out, "## Entrypoints\n");
                for entrypoint in &bundle.entrypoints {
                    let _ = writeln!(
                        out,
                        "- {} {} ({}:{})",
                        entrypoint.kind, entrypoint.name, entrypoint.file, entrypoint.line
                    );
                }
                let _ = writeln!(out);
            }

            if let Some(rules_report) = &bundle.rules {
                let _ = writeln!(out, "## Architecture rules\n");
                if let Some(error) = &rules_report.config_error {
                    let _ = writeln!(out, "- config error: {}", md_escape(error));
                }
                if rules_report.rules.is_empty() {
                    let _ = writeln!(out, "- No `.coding/architecture.json` rules configured.");
                } else {
                    for rule in &rules_report.rules {
                        let _ = writeln!(
                            out,
                            "- `{}` ({}) — {} ({} offending edge(s))",
                            rule.name, rule.kind, rule.status, rule.offending_total
                        );
                    }
                }
                let _ = writeln!(out);
            }

            let _ = writeln!(out, "## Notes\n");
            let _ = writeln!(
                out,
                "- Static extraction from source only; routes, tables, symbols and edges are \
                 reported with their source anchors and confidence."
            );
            let _ = writeln!(
                out,
                "- Centrality is approximate: PageRank uses at most {}/{} iterations over at most \
                 {} nodes.",
                stats.pagerank_iterations,
                super::stats::PAGERANK_ITERATIONS,
                stats.pagerank_nodes_considered
            );
            let raw_len = out.len();
            if raw_len > MAX_DOC_MARKDOWN_BYTES {
                out = truncate(&out, MAX_DOC_MARKDOWN_BYTES);
                truncated = true;
            }
            let mut report = DocumentationReport {
                schema: DOCS_SCHEMA.to_owned(),
                format: format.as_str().to_owned(),
                title,
                markdown: Some(out),
                json: None,
                truncated,
                digest: String::new(),
            };
            if let Ok(digest) = digest_value(&report) {
                report.digest = digest;
            }
            Ok(report)
        }
    }
}

fn md_escape(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    fn fixture() -> Tree {
        tree_of(&[
            ("crates/svc/Cargo.toml", "[package]\nname=\"svc\"\n"),
            (
                "crates/svc/src/main.rs",
                "pub fn main() { setup(); }\npub fn setup() { axum::Router::new().route(\"/api/items\", get(list)); }\npub fn list() { helper(); }\npub fn helper() {}\n",
            ),
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY,\n  name text NOT NULL\n);\n",
            ),
        ])
    }

    #[test]
    fn api_surface_lists_routes_handlers_and_components() {
        let tree = fixture();
        let report = api_surface_document(&tree, &Scope::default()).expect("surface");
        assert_eq!(report.schema, API_SURFACE_SCHEMA);
        let route = report
            .routes
            .iter()
            .find(|route| route.route == "/api/items")
            .expect("route");
        assert_eq!(route.method, "GET");
        assert_eq!(route.handler.as_deref(), Some("list"));
        assert!(route.handler_symbol.is_some());
        assert!(route.component.is_some());
        assert_eq!(report.by_method.get("GET"), Some(&1));
        assert_ne!(report.digest, "");
    }

    #[test]
    fn data_models_matches_model_to_plural_table() {
        let tree = tree_of(&[
            (
                "src/lib.rs",
                "pub struct Item { pub id: i64 }\npub struct Unrelated { value: i32 }\n",
            ),
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY\n);\n",
            ),
        ]);
        let report = data_models_document(&tree, &Scope::default()).expect("models");
        assert_eq!(report.tables.len(), 1);
        let item = report
            .models
            .iter()
            .find(|model| model.name == "Item")
            .expect("Item model");
        assert_eq!(item.table.as_deref(), Some("items"));
        assert_eq!(item.table_match.as_deref(), Some("plural"));
        let unrelated = report
            .models
            .iter()
            .find(|model| model.name == "Unrelated")
            .expect("Unrelated model");
        assert_eq!(unrelated.table, None);
    }

    #[test]
    fn entrypoints_include_routes_and_main() {
        let tree = fixture();
        let report = entrypoints_document(&tree, &Scope::default()).expect("entrypoints");
        assert!(report.entrypoints.iter().any(|entry| entry.kind == "route"));
        assert!(report.entrypoints.iter().any(|entry| entry.kind == "main"));
    }

    #[test]
    fn service_graph_aggregates_component_calls_and_imports() {
        let tree = tree_of(&[
            ("a/Cargo.toml", "[package]\nname=\"a\"\n"),
            (
                "a/src/a.rs",
                "use crate::b::run;\npub fn entry() { run(); }\n",
            ),
            ("b/Cargo.toml", "[package]\nname=\"b\"\n"),
            ("b/src/b.rs", "pub fn run() {}\n"),
        ]);
        let report = service_graph_document(&tree, &Scope::default()).expect("service graph");
        assert!(report.nodes.iter().any(|node| node.path == "a"));
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.from == "module:a" && edge.to == "module:b")
        );
        assert!(report.nodes_total >= 2);
    }

    #[test]
    fn call_graph_contains_calls_and_is_capped_metadata() {
        let tree = fixture();
        let scope = Scope::default();
        let graph_doc = build_graph(&tree, &scope).expect("graph");
        let report = call_graph(&graph_doc);
        assert_ne!(report.nodes.len(), 0);
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.from.contains("#main:") || edge.from.contains("#setup:"))
        );
        assert!(!report.truncated);
        assert_ne!(report.digest, "");
    }

    #[test]
    fn docs_markdown_and_json_are_deterministic_and_anchored() {
        let tree = fixture();
        let scope = Scope::default();
        let first = docs_document(&tree, &scope, DocsFormat::Markdown, None).expect("md");
        let second = docs_document(&tree, &scope, DocsFormat::Markdown, None).expect("md2");
        assert_eq!(first, second);
        let markdown = first.markdown.as_deref().unwrap_or_default();
        assert!(markdown.contains("# Project documentation"));
        assert!(markdown.contains("GET /api/items"));
        assert!(markdown.contains("migrations/0001.sql:1"));
        let json = docs_document(&tree, &scope, DocsFormat::Json, Some("Svc docs")).expect("json");
        assert_eq!(json.title, "Svc docs");
        assert!(json.json.is_some());
        assert_eq!(DocsFormat::parse("markdown"), Some(DocsFormat::Markdown));
        assert_eq!(DocsFormat::parse("nope"), None);
    }
}
