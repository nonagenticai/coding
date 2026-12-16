//! Programmatic UML and architecture diagram generation from the workspace code graph.
//!
//! Supports class, package, component, sequence, er and use-case diagrams. Each generated
//! diagram renders to:
//!
//! * `conveyor_uml`: a JSON document conforming to conveyor's `conveyor-uml-2.5.1-v1` profile
//!   model snapshot (`model` / `elements` / `relationships` / `views`), with deterministic UUIDs
//!   and code anchors in each element's `meta`, ready to import, validate and render;
//! * `mermaid`, `plantuml`, `dot`: deterministic text renderings;
//! * structured `coding.diagram/1` nodes and edges in the same response.
//!
//! Every diagram is derived only from graph facts: no element is invented, and the diagram
//! records its derivation method and element/relationship counts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::workspace::sha256_hex;

use super::graph::parse_sql_tables;
use super::{
    Confidence, DIAGRAM_SCHEMA, EdgeKind, Graph, NodeKind, collapse, digest_value, truncate,
};

/// The maximum elements one diagram carries.
const MAX_DIAGRAM_ELEMENTS: usize = 300;
/// The maximum relationships one diagram carries.
const MAX_DIAGRAM_RELATIONSHIPS: usize = 500;
/// The maximum sequence entries one diagram carries.
const MAX_SEQUENCE_MESSAGES: usize = 120;
/// The maximum columns rendered per ER entity.
const MAX_ER_COLUMNS: usize = 60;

/// The diagram families this generator understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagramKind {
    Class,
    Package,
    Component,
    Sequence,
    Er,
    UseCase,
}

impl DiagramKind {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Package => "package",
            Self::Component => "component",
            Self::Sequence => "sequence",
            Self::Er => "er",
            Self::UseCase => "use_case",
        }
    }

    /// The conveyor UML `model_view.meta.diagram_kind` this diagram maps to.
    fn conveyor_diagram_kind(self) -> &'static str {
        match self {
            Self::Class | Self::Er => "class",
            Self::Package => "package",
            Self::Component => "component",
            Self::Sequence => "sequence",
            Self::UseCase => "use_case",
        }
    }
}

/// Output formats a diagram request may select.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagramFormat {
    ConveyorUml,
    Mermaid,
    Plantuml,
    Dot,
}

impl DiagramFormat {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConveyorUml => "conveyor_uml",
            Self::Mermaid => "mermaid",
            Self::Plantuml => "plantuml",
            Self::Dot => "dot",
        }
    }
}

/// One node of a generated diagram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramNode {
    pub id: String,
    pub label: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// One edge of a generated diagram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// One generated diagram with its structure and requested renderings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedDiagram {
    pub kind: DiagramKind,
    pub method: String,
    pub nodes: Vec<DiagramNode>,
    pub edges: Vec<DiagramEdge>,
    pub truncated: bool,
    pub formats: BTreeMap<String, String>,
    pub digest: String,
}

/// The diagram response document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramDocument {
    pub schema: String,
    pub diagrams: Vec<GeneratedDiagram>,
    pub digest: String,
}

/// Generate the requested diagrams with the requested formats.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
pub fn generate(
    graph: &Graph,
    files: &BTreeMap<&str, &str>,
    requests: &[(DiagramKind, Vec<DiagramFormat>)],
) -> DiagramDocument {
    let mut diagrams = Vec::new();
    for (kind, formats) in requests {
        let (nodes, edges, truncated, method) = match kind {
            DiagramKind::Class => class_model(graph),
            DiagramKind::Package => package_model(graph, false),
            DiagramKind::Component => package_model(graph, true),
            DiagramKind::Sequence => sequence_model(graph),
            DiagramKind::Er => er_model(files),
            DiagramKind::UseCase => use_case_model(graph),
        };
        let mut rendered = BTreeMap::new();
        for format in formats {
            let text = match format {
                DiagramFormat::ConveyorUml => conveyor_uml_document(*kind, &nodes, &edges),
                DiagramFormat::Mermaid => mermaid(*kind, &nodes, &edges),
                DiagramFormat::Plantuml => plantuml(*kind, &nodes, &edges),
                DiagramFormat::Dot => dot(*kind, &nodes, &edges),
            };
            rendered.insert(format.as_str().to_owned(), text);
        }
        let mut diagram = GeneratedDiagram {
            kind: *kind,
            method: method.to_owned(),
            nodes,
            edges,
            truncated,
            formats: rendered,
            digest: String::new(),
        };
        if let Ok(digest) = digest_value(&diagram) {
            diagram.digest = digest;
        }
        diagrams.push(diagram);
    }
    let mut document = DiagramDocument {
        schema: DIAGRAM_SCHEMA.to_owned(),
        diagrams,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&document) {
        document.digest = digest;
    }
    document
}

#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn class_model(graph: &Graph) -> (Vec<DiagramNode>, Vec<DiagramEdge>, bool, &'static str) {
    let type_kinds = [
        "class",
        "struct",
        "trait",
        "interface",
        "enum",
        "type",
        "union",
    ];
    let mut nodes: Vec<DiagramNode> = Vec::new();
    let mut selected: BTreeSet<String> = BTreeSet::new();
    let mut type_to_element: BTreeMap<String, String> = BTreeMap::new();
    let mut truncated = false;
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Symbol)
    {
        let symbol_kind = node.attrs.get("symbol_kind").map_or("", String::as_str);
        if !type_kinds.contains(&symbol_kind) {
            continue;
        }
        if nodes.len() >= MAX_DIAGRAM_ELEMENTS {
            truncated = true;
            break;
        }
        let uml_kind = match symbol_kind {
            "trait" | "interface" => "interface",
            "enum" => "enumeration",
            "type" | "union" => "datatype",
            _ => "class",
        };
        let members: Vec<String> = graph
            .nodes
            .iter()
            .filter(|candidate| candidate.kind == NodeKind::Symbol)
            .filter(|candidate| {
                candidate.attrs.get("parent").is_some_and(|parent| {
                    node.qualified
                        .as_deref()
                        .is_some_and(|q| parent == q || parent.starts_with(&format!("{q}.")))
                }) && candidate.path == node.path
            })
            .filter_map(|member| member.signature.clone())
            .take(60)
            .collect();
        let details = if members.is_empty() {
            None
        } else {
            Some(truncate(&members.join("\n"), 2000))
        };
        nodes.push(DiagramNode {
            id: node.id.clone(),
            label: node.qualified.clone().unwrap_or_else(|| node.name.clone()),
            kind: uml_kind.to_owned(),
            details,
            path: node.path.clone(),
            line: node.start_line,
        });
        selected.insert(node.id.clone());
        type_to_element.insert(node.id.clone(), node.id.clone());
    }
    let owner_of = |id: &str| -> Option<String> {
        // Map a member/function to a type whose qualified name prefixes it.
        graph.nodes.iter().find_map(|node| {
            if node.id != id || !selected.contains(id) {
                return None;
            }
            type_to_element.get(&node.id).cloned()
        })
    };
    let mut edges: Vec<DiagramEdge> = Vec::new();
    for edge in &graph.edges {
        if matches!(edge.kind, EdgeKind::Extends | EdgeKind::Implements)
            && selected.contains(&edge.from)
            && selected.contains(&edge.to)
        {
            let label = if edge.kind == EdgeKind::Extends {
                "generalization"
            } else {
                "realization"
            };
            edges.push(DiagramEdge {
                from: edge.from.clone(),
                to: edge.to.clone(),
                kind: label.to_owned(),
                label: Some(label.to_owned()),
            });
        }
    }
    // Dependency edges between type elements through member calls, bounded and deduplicated.
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Calls || edges.len() >= MAX_DIAGRAM_RELATIONSHIPS {
            continue;
        }
        if let (Some(from), Some(to)) = (owner_of(&edge.from), owner_of(&edge.to))
            && from != to
            && seen_pairs.insert((from.clone(), to.clone()))
        {
            edges.push(DiagramEdge {
                from,
                to,
                kind: "dependency".to_owned(),
                label: Some("dependency".to_owned()),
            });
        }
    }
    if edges.len() >= MAX_DIAGRAM_RELATIONSHIPS {
        truncated = true;
    }
    (
        nodes,
        edges,
        truncated,
        "tree_sitter_symbols_with_call_and_inheritance_edges",
    )
}

#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn package_model(
    graph: &Graph,
    component_view: bool,
) -> (Vec<DiagramNode>, Vec<DiagramEdge>, bool, &'static str) {
    let mut nodes = Vec::new();
    let mut truncated = false;
    let mut selected: BTreeSet<String> = BTreeSet::new();
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Module)
    {
        if nodes.len() >= MAX_DIAGRAM_ELEMENTS {
            truncated = true;
            break;
        }
        // Both families render with the profile's package/component element kind.
        let profile_kind = if component_view {
            "component"
        } else {
            "package"
        };
        nodes.push(DiagramNode {
            id: node.id.clone(),
            label: node.name.clone(),
            kind: profile_kind.to_owned(),
            details: None,
            path: node.path.clone(),
            line: None,
        });
        selected.insert(node.id.clone());
    }
    let mut edges = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Imports {
            continue;
        }
        if edges.len() >= MAX_DIAGRAM_RELATIONSHIPS {
            truncated = true;
            break;
        }
        let (Some(from_file), Some(to_file)) = (
            edge.from.strip_prefix("file:"),
            edge.to.strip_prefix("file:"),
        ) else {
            continue;
        };
        // Derive module ids directly from the graph's module markers.
        let from_mod = module_for_file(graph, from_file);
        let to_mod = module_for_file(graph, to_file);
        if let (Some(from_mod), Some(to_mod)) = (from_mod, to_mod)
            && from_mod != to_mod
            && selected.contains(&from_mod)
            && selected.contains(&to_mod)
            && seen.insert((from_mod.clone(), to_mod.clone()))
        {
            edges.push(DiagramEdge {
                from: from_mod,
                to: to_mod,
                kind: "dependency".to_owned(),
                label: Some("imports".to_owned()),
            });
        }
    }
    let method = if component_view {
        "module_import_edges_manifest_components"
    } else {
        "module_import_edges_package_boundaries"
    };
    (nodes, edges, truncated, method)
}

fn module_for_file(graph: &Graph, file: &str) -> Option<String> {
    let target = format!("file:{file}");
    graph
        .edges
        .iter()
        .find(|edge| {
            edge.kind == EdgeKind::Contains && edge.to == target && edge.from.starts_with("module:")
        })
        .map(|edge| edge.from.clone())
}

#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn sequence_model(graph: &Graph) -> (Vec<DiagramNode>, Vec<DiagramEdge>, bool, &'static str) {
    let handler_targets: BTreeSet<&str> = graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::RouteHandler)
        .map(|edge| edge.to.as_str())
        .collect();
    let entry_symbols: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| {
            node.kind == NodeKind::Symbol
                && (handler_targets.contains(node.id.as_str()) || node.name == "main")
        })
        .map(|node| node.id.clone())
        .collect();
    let mut lifeline_by_symbol: BTreeMap<String, String> = BTreeMap::new();
    let mut nodes: Vec<DiagramNode> = Vec::new();
    let mut seen_modules: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;

    // Breadth: entrypoint symbols derive their owning module lifelines, then callees two levels.
    let mut frontier: Vec<String> = entry_symbols;
    for depth in 0..2 {
        let mut next: Vec<String> = Vec::new();
        for id in &frontier {
            let module = owning_module(graph, id);
            if let Some(module) = module {
                let lifeline_id = format!("lifeline:{module}");
                lifeline_by_symbol.insert(id.clone(), lifeline_id.clone());
                if seen_modules.insert(module.clone()) {
                    if nodes.len() >= MAX_DIAGRAM_ELEMENTS {
                        truncated = true;
                    } else {
                        nodes.push(DiagramNode {
                            id: lifeline_id,
                            label: module.strip_prefix("module:").unwrap_or(&module).to_owned(),
                            kind: "lifeline".to_owned(),
                            details: None,
                            path: None,
                            line: None,
                        });
                    }
                }
            }
            if depth < 1 {
                for edge in graph.edges.iter().filter(|edge| {
                    edge.kind == EdgeKind::Calls
                        && edge.from == *id
                        && edge.confidence != Confidence::Candidate
                }) {
                    next.push(edge.to.clone());
                    next.retain(|candidate| candidate != id);
                }
            }
        }
        next.sort();
        next.dedup();
        if next.len() > 50 {
            next.truncate(50);
            truncated = true;
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    let mut edges: Vec<DiagramEdge> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Calls || edge.confidence == Confidence::Candidate {
            continue;
        }
        let (Some(from), Some(to)) = (
            lifeline_by_symbol.get(&edge.from),
            lifeline_by_symbol.get(&edge.to),
        ) else {
            continue;
        };
        if from == to {
            continue;
        }
        let target_name = graph
            .nodes
            .iter()
            .find(|node| node.id == edge.to)
            .map_or_else(String::new, |node| node.name.clone());
        if edges.len() >= MAX_SEQUENCE_MESSAGES {
            truncated = true;
            break;
        }
        if seen.insert((from.clone(), to.clone(), target_name.clone())) {
            edges.push(DiagramEdge {
                from: from.clone(),
                to: to.clone(),
                kind: "message".to_owned(),
                label: Some(truncate(&target_name, 100)),
            });
        }
    }
    (
        nodes,
        edges,
        truncated,
        "static_call_graph_two_levels_from_entrypoints",
    )
}

fn owning_module(graph: &Graph, symbol_id: &str) -> Option<String> {
    let node = graph.nodes.iter().find(|node| node.id == symbol_id)?;
    let path = node.path.as_deref()?;
    module_for_file(graph, path)
}

#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn er_model(
    files: &BTreeMap<&str, &str>,
) -> (Vec<DiagramNode>, Vec<DiagramEdge>, bool, &'static str) {
    let mut tables = Vec::new();
    for (path, text) in files {
        if super::has_extension(path, "sql") {
            tables.extend(parse_sql_tables(path, text));
        }
    }
    let names: BTreeSet<String> = tables.iter().map(|t| t.name.clone()).collect();
    let mut nodes = Vec::new();
    let mut truncated = false;
    for table in &tables {
        if nodes.len() >= MAX_DIAGRAM_ELEMENTS {
            truncated = true;
            break;
        }
        let details: Vec<String> = table
            .columns
            .iter()
            .take(MAX_ER_COLUMNS)
            .map(|column| format!("{}: {}", column.name, column.type_hint))
            .collect();
        nodes.push(DiagramNode {
            id: format!("table:{}", table.name),
            label: table.name.clone(),
            kind: "class".to_owned(),
            details: Some(truncate(&details.join("\n"), 2000)),
            path: Some(table.path.clone()),
            line: Some(table.line),
        });
    }
    let mut edges = Vec::new();
    let mut seen = BTreeSet::new();
    for table in &tables {
        for column in &table.columns {
            let Some(prefix) = column.name.strip_suffix("_id") else {
                continue;
            };
            if prefix.is_empty() || column.name == "id" {
                continue;
            }
            let candidates = [
                prefix.to_owned(),
                format!("{prefix}s"),
                format!("{prefix}es"),
            ];
            for candidate in candidates {
                if candidate != table.name && names.contains(&candidate) {
                    let pair = (
                        format!("table:{}", table.name),
                        format!("table:{candidate}"),
                    );
                    if seen.insert(pair.clone()) && edges.len() < MAX_DIAGRAM_RELATIONSHIPS {
                        edges.push(DiagramEdge {
                            from: pair.0,
                            to: pair.1,
                            kind: "association".to_owned(),
                            label: Some(column.name.clone()),
                        });
                    }
                    break;
                }
            }
        }
    }
    (
        nodes,
        edges,
        truncated,
        "sql_migrations_table_and_foreign_key_columns",
    )
}

#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn use_case_model(graph: &Graph) -> (Vec<DiagramNode>, Vec<DiagramEdge>, bool, &'static str) {
    let mut nodes: Vec<DiagramNode> = Vec::new();
    let mut edges: Vec<DiagramEdge> = Vec::new();
    let mut truncated = false;
    let actor_id = "actor:client".to_owned();
    let mut has_routes = false;
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Route)
    {
        if nodes.len() >= MAX_DIAGRAM_ELEMENTS.saturating_sub(1) {
            truncated = true;
            break;
        }
        has_routes = true;
        nodes.push(DiagramNode {
            id: format!("usecase:{}", node.id),
            label: format!(
                "{} {}",
                node.attrs.get("method").cloned().unwrap_or_default(),
                node.attrs.get("route").cloned().unwrap_or_default()
            ),
            kind: "use_case".to_owned(),
            details: None,
            path: node.path.clone(),
            line: node.start_line,
        });
        edges.push(DiagramEdge {
            from: actor_id.clone(),
            to: format!("usecase:{}", node.id),
            kind: "association".to_owned(),
            label: None,
        });
    }
    if has_routes {
        nodes.insert(
            0,
            DiagramNode {
                id: actor_id,
                label: "client".to_owned(),
                kind: "actor".to_owned(),
                details: None,
                path: None,
                line: None,
            },
        );
    }
    (nodes, edges, truncated, "route_inventory_as_use_cases")
}

fn deterministic_uuid(seed: &str) -> String {
    let hex = sha256_hex(seed.as_bytes());
    let mut bytes = [0u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let pair = hex.get(index * 2..index * 2 + 2).unwrap_or("00");
        *slot = u8::from_str_radix(pair, 16).unwrap_or(0);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Conveyor `conveyor-uml-2.5.1-v1` model snapshot JSON for one diagram.
#[allow(clippy::too_many_lines)] // reason: one per-language/format render table reads clearer together.
fn conveyor_uml_document(
    kind: DiagramKind,
    nodes: &[DiagramNode],
    edges: &[DiagramEdge],
) -> String {
    let model_id = deterministic_uuid(&format!("coding:diagram:{}", kind.as_str()));
    let view_id = deterministic_uuid(&format!("coding:diagram:{}:view", kind.as_str()));
    let mut elements = Vec::new();
    let mut relationships = Vec::new();
    let mut objects = Vec::new();
    let mut connections = Vec::new();
    let mut element_id_by_node: BTreeMap<&str, String> = BTreeMap::new();
    let mut object_id_by_node: BTreeMap<&str, String> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let element_id = deterministic_uuid(&format!("element:{}", node.id));
        let object_id = deterministic_uuid(&format!("object:{}", node.id));
        let profile_kind = match node.kind.as_str() {
            "class" | "interface" | "enumeration" | "datatype" | "package" | "component"
            | "object" | "actor" | "use_case" | "lifeline" => node.kind.as_str(),
            _ => "class",
        };
        element_id_by_node.insert(node.id.as_str(), element_id.clone());
        object_id_by_node.insert(node.id.as_str(), object_id.clone());
        let column = index % 6;
        let row = index / 6;
        let x = 40.0 + f64::from(u32::try_from(column).unwrap_or(0)) * 220.0;
        let y = 40.0 + f64::from(u32::try_from(row).unwrap_or(0)) * 130.0;
        let mut meta = json!({
            "code_anchor": {
                "id": node.id,
                "path": node.path,
                "line": node.line,
            }
        });
        if kind == DiagramKind::Er {
            meta["code_diagram_kind"] = json!("er");
        }
        elements.push(json!({
            "id": element_id,
            "kind": profile_kind,
            "name": node.label,
            "documentation": node.details.clone().unwrap_or_default(),
            "parent_element_id": null,
            "meta": meta
        }));
        objects.push(json!({
            "id": object_id,
            "element_id": element_id,
            "parent_object_id": null,
            "kind": "element",
            "bounds": {"x": x, "y": y, "w": 180.0, "h": 90.0},
            "style": {},
            "label": null,
            "position": index
        }));
    }
    for edge in edges {
        let (Some(from_node), Some(to_node)) = (
            element_id_by_node.get(edge.from.as_str()),
            element_id_by_node.get(edge.to.as_str()),
        ) else {
            continue;
        };
        let profile_kind = match edge.kind.as_str() {
            "generalization" | "realization" | "association" | "aggregation" | "composition"
            | "dependency" | "include" | "extend" | "message" => edge.kind.as_str(),
            _ => "dependency",
        };
        let rel_id =
            deterministic_uuid(&format!("rel:{}:{}:{}", kind.as_str(), edge.from, edge.to));
        relationships.push(json!({
            "id": rel_id,
            "kind": profile_kind,
            "source_id": from_node,
            "target_id": to_node,
            "meta": {"code_label": edge.label}
        }));
        if let (Some(from_obj), Some(to_obj)) = (
            object_id_by_node.get(edge.from.as_str()),
            object_id_by_node.get(edge.to.as_str()),
        ) {
            connections.push(json!({
                "id": deterministic_uuid(&format!("conn:{}:{}:{}", kind.as_str(), edge.from, edge.to)),
                "relationship_id": rel_id,
                "source_object_id": from_obj,
                "target_object_id": to_obj,
                "bendpoints": [],
                "style": {}
            }));
        }
    }
    let doc = json!({
        "model": {
            "id": model_id,
            "language": "uml",
            "language_version": "2.5.1",
            "title": format!("code {}", kind.as_str()),
            "description": "Generated from the workspace code graph by coding intelligence",
            "meta": {"generator": "coding", "diagram_kind": kind.as_str()}
        },
        "elements": elements,
        "relationships": relationships,
        "views": [{
            "id": view_id,
            "kind": "uml_diagram",
            "name": format!("Code {}", kind.as_str()),
            "meta": {
                "diagram_kind": kind.conveyor_diagram_kind(),
                "code_diagram_kind": kind.as_str()
            },
            "objects": objects,
            "connections": connections
        }]
    });
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
}

#[allow(clippy::too_many_lines, clippy::format_push_string)] // reason: one render table; push_str(&format!) keeps each line readable.
fn mermaid(kind: DiagramKind, nodes: &[DiagramNode], edges: &[DiagramEdge]) -> String {
    let alias: BTreeMap<&str, String> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id.as_str(), format!("n{index}")))
        .collect();
    let mut out = String::new();
    match kind {
        DiagramKind::Class | DiagramKind::Er => {
            out.push_str("classDiagram\n");
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                out.push_str(&format!(
                    "  class {}[\"{}\"]\n",
                    a,
                    escape_mermaid(&node.label)
                ));
                if let Some(details) = &node.details {
                    for line in details.lines().take(30) {
                        out.push_str(&format!("  {} : {}\n", a, escape_mermaid(line)));
                    }
                }
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                let arrow = match edge.kind.as_str() {
                    "generalization" => "<|--",
                    "realization" => "<|..",
                    "composition" => "*--",
                    "aggregation" => "o--",
                    _ => "..>",
                };
                out.push_str(&format!(
                    "  {} {} {}{}\n",
                    b,
                    arrow,
                    a,
                    edge.label
                        .as_deref()
                        .map_or_else(String::new, |l| format!(" : {}", escape_mermaid(l)))
                ));
            }
        }
        DiagramKind::Sequence => {
            out.push_str("sequenceDiagram\n");
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                out.push_str(&format!(
                    "  participant {} as {}\n",
                    a,
                    escape_mermaid(&node.label)
                ));
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!(
                    "  {}->>{}: {}\n",
                    a,
                    b,
                    escape_mermaid(edge.label.as_deref().unwrap_or("call"))
                ));
            }
        }
        DiagramKind::UseCase => {
            out.push_str("flowchart LR\n");
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                let shape = match node.kind.as_str() {
                    "actor" => format!("  {}([\"{}\"])\n", a, escape_mermaid(&node.label)),
                    "use_case" => format!("  {}((\"{}\"))\n", a, escape_mermaid(&node.label)),
                    _ => format!("  {a}[\"{}\"]\n", escape_mermaid(&node.label)),
                };
                out.push_str(&shape);
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!("  {a} --> {b}\n"));
            }
        }
        DiagramKind::Package | DiagramKind::Component => {
            out.push_str("flowchart LR\n");
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                out.push_str(&format!("  {a}[\"{}\"]\n", escape_mermaid(&node.label)));
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!("  {a} --> {b}\n"));
            }
        }
    }
    out
}

fn escape_mermaid(text: &str) -> String {
    collapse(text).replace('"', "'")
}

#[allow(clippy::too_many_lines, clippy::format_push_string)] // reason: one render table; push_str(&format!) keeps each line readable.
fn plantuml(kind: DiagramKind, nodes: &[DiagramNode], edges: &[DiagramEdge]) -> String {
    let alias: BTreeMap<&str, String> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id.as_str(), format!("N{index}")))
        .collect();
    let mut out = String::from("@startuml\n");
    match kind {
        DiagramKind::Class | DiagramKind::Er => {
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                let keyword = match node.kind.as_str() {
                    "interface" => "interface",
                    "enumeration" => "enum",
                    _ if node.kind == "datatype" => "class",
                    _ => "class",
                };
                out.push_str(&format!(
                    "{keyword} \"{}\" as {a} {{\n",
                    escape_puml(&node.label)
                ));
                if let Some(details) = &node.details {
                    for line in details.lines().take(40) {
                        out.push_str(&format!("  {}\n", escape_puml(line)));
                    }
                }
                out.push_str("}\n");
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                let arrow = match edge.kind.as_str() {
                    "generalization" => "--|>",
                    "realization" => "..|>",
                    "composition" => "*--",
                    "aggregation" => "o--",
                    _ => "..>",
                };
                out.push_str(&format!("{b} {arrow} {a}\n"));
            }
        }
        DiagramKind::Sequence => {
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                out.push_str(&format!(
                    "participant \"{}\" as {a}\n",
                    escape_puml(&node.label)
                ));
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!(
                    "{a} -> {b} : {}\n",
                    escape_puml(edge.label.as_deref().unwrap_or("call"))
                ));
            }
        }
        DiagramKind::UseCase => {
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                if node.kind == "actor" {
                    out.push_str(&format!("actor \"{}\" as {a}\n", escape_puml(&node.label)));
                } else {
                    out.push_str(&format!(
                        "usecase \"{}\" as {a}\n",
                        escape_puml(&node.label)
                    ));
                }
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!("{a} --> {b}\n"));
            }
        }
        DiagramKind::Package | DiagramKind::Component => {
            for node in nodes {
                let Some(a) = alias.get(node.id.as_str()) else {
                    continue;
                };
                out.push_str(&format!(
                    "{} \"{}\" as {a}\n",
                    if kind == DiagramKind::Component {
                        "component"
                    } else {
                        "package"
                    },
                    escape_puml(&node.label)
                ));
            }
            for edge in edges {
                let (Some(a), Some(b)) =
                    (alias.get(edge.from.as_str()), alias.get(edge.to.as_str()))
                else {
                    continue;
                };
                out.push_str(&format!("{a} ..> {b}\n"));
            }
        }
    }
    out.push_str("@enduml\n");
    out
}

fn escape_puml(text: &str) -> String {
    collapse(text).replace('"', "'")
}

#[allow(clippy::too_many_lines, clippy::format_push_string)] // reason: one render table; push_str(&format!) keeps each line readable.
fn dot(kind: DiagramKind, nodes: &[DiagramNode], edges: &[DiagramEdge]) -> String {
    let mut out = format!("digraph \"{}\" {{\n  rankdir=LR;\n", kind.as_str());
    for node in nodes {
        let shape = match node.kind.as_str() {
            "actor" | "use_case" => "ellipse",
            _ => "box",
        };
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\", shape={}];\n",
            dot_escape(&node.id),
            dot_escape(&node.label),
            shape
        ));
    }
    for edge in edges {
        let style = match edge.kind.as_str() {
            "realization" | "dependency" => "dashed",
            _ => "solid",
        };
        let label = edge.label.as_deref().map_or_else(
            || format!(" [style={style}]"),
            |l| format!(" [label=\"{}\", style={}]", dot_escape(l), style),
        );
        out.push_str(&format!(
            "  \"{}\" -> \"{}\"{label};\n",
            dot_escape(&edge.from),
            dot_escape(&edge.to)
        ));
    }
    out.push_str("}\n");
    out
}

fn dot_escape(text: &str) -> String {
    let collapsed = collapse(text);
    collapsed
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

/// Validate a diagram request kind string.
#[must_use]
pub fn parse_kind(value: &str) -> Option<DiagramKind> {
    Some(match value {
        "class" => DiagramKind::Class,
        "package" => DiagramKind::Package,
        "component" => DiagramKind::Component,
        "sequence" => DiagramKind::Sequence,
        "er" => DiagramKind::Er,
        "use_case" => DiagramKind::UseCase,
        _ => return None,
    })
}

/// Validate a diagram format string.
#[must_use]
pub fn parse_format(value: &str) -> Option<DiagramFormat> {
    Some(match value {
        "conveyor_uml" => DiagramFormat::ConveyorUml,
        "mermaid" => DiagramFormat::Mermaid,
        "plantuml" => DiagramFormat::Plantuml,
        "dot" => DiagramFormat::Dot,
        _ => return None,
    })
}

/// Ensure a diagram node's label is bounded for rendering.
#[must_use]
pub fn bounded_label(label: &str) -> String {
    truncate(&collapse(label), 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};
    use serde_json::Value;

    fn fixture() -> (Graph, BTreeMap<&'static str, &'static str>) {
        let files: Vec<(&'static str, &'static str)> = vec![
            ("a/Cargo.toml", "[package]\nname=\"a\"\n"),
            (
                "a/src/lib.rs",
                "pub struct Item { pub id: i64 }\nimpl Item { pub fn new() -> Self { Self { id: 1 } } }\npub trait Repo {}\nimpl Repo for Item {}\npub fn handler() { Item::new(); }\npub fn setup() { axum::Router::new().route(\"/api/items\", get(handler)); }\n",
            ),
            ("b/Cargo.toml", "[package]\nname=\"b\"\n"),
            (
                "b/src/lib.rs",
                "use crate::a::handler;\npub fn call() { handler(); }\n",
            ),
            (
                "migrations/0001.sql",
                "CREATE TABLE users (\n  id uuid PRIMARY KEY,\n  name text\n);\nCREATE TABLE orders (\n  id uuid PRIMARY KEY,\n  user_id uuid REFERENCES users(id)\n);\n",
            ),
        ];
        let tree = tree_of(&files);
        let selected = files.into_iter().collect::<BTreeMap<_, _>>();
        (
            build_graph(&tree, &Scope::default()).expect("graph"),
            selected,
        )
    }

    #[test]
    fn generates_all_diagram_families_in_all_formats() {
        let (graph, files) = fixture();
        let requests: Vec<(DiagramKind, Vec<DiagramFormat>)> = [
            DiagramKind::Class,
            DiagramKind::Package,
            DiagramKind::Component,
            DiagramKind::Sequence,
            DiagramKind::Er,
            DiagramKind::UseCase,
        ]
        .into_iter()
        .map(|kind| {
            (
                kind,
                vec![
                    DiagramFormat::ConveyorUml,
                    DiagramFormat::Mermaid,
                    DiagramFormat::Plantuml,
                    DiagramFormat::Dot,
                ],
            )
        })
        .collect();
        let document = generate(&graph, &files, &requests);
        assert_eq!(document.schema, "coding.diagram/1");
        assert_eq!(document.diagrams.len(), 6);
        for diagram in &document.diagrams {
            for format in ["conveyor_uml", "mermaid", "plantuml", "dot"] {
                assert!(
                    diagram.formats.contains_key(format),
                    "{} missing {format}",
                    diagram.kind.as_str()
                );
            }
            let uml: Value =
                serde_json::from_str(&diagram.formats["conveyor_uml"]).expect("uml json");
            assert_eq!(uml["model"]["language"], "uml");
            assert_eq!(uml["model"]["language_version"], "2.5.1");
            assert_ne!(diagram.digest, "");
        }
        let class = document
            .diagrams
            .iter()
            .find(|d| d.kind == DiagramKind::Class)
            .expect("class");
        assert!(class.nodes.iter().any(|n| n.label.contains("Item")));
        let er = document
            .diagrams
            .iter()
            .find(|d| d.kind == DiagramKind::Er)
            .expect("er");
        assert_eq!(er.nodes.len(), 2);
        let sequence = document
            .diagrams
            .iter()
            .find(|d| d.kind == DiagramKind::Sequence)
            .expect("sequence");
        assert_ne!(sequence.nodes, []);
    }

    #[test]
    fn diagram_generation_is_deterministic() {
        let (graph, files) = fixture();
        let requests = vec![(
            DiagramKind::Class,
            vec![DiagramFormat::ConveyorUml, DiagramFormat::Mermaid],
        )];
        let first = generate(&graph, &files, &requests);
        let second = generate(&graph, &files, &requests);
        assert_eq!(first, second);
    }

    #[test]
    fn parse_helpers_refuse_unknown_values() {
        assert!(parse_kind("bogus").is_none());
        assert!(parse_format("bogus").is_none());
        assert_eq!(parse_kind("class"), Some(DiagramKind::Class));
        assert_eq!(parse_format("dot"), Some(DiagramFormat::Dot));
    }
}
