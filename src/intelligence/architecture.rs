//! Low-level architecture artifact bundle (`coding.architecture/1`) extracted from the code graph:
//! components, interfaces/API routes, data entities, external dependencies, environment
//! integrations and runtime entrypoints with stable ids and source anchors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::analyses::{AnalysisKind, analyse};
use super::graph::parse_sql_tables;
use super::has_extension;
use super::{ARCHITECTURE_SCHEMA, EdgeKind, Graph, NodeKind, collapse, digest_value, truncate};

const MAX_INTEGRATIONS: usize = 1_000;
const MAX_DATA_ENTITIES: usize = 500;

static ENV_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let sources: &[&str] = &[
        r#"env::var\(\s*"([A-Z][A-Z0-9_]+)"\s*\)"#,
        r#"os\.environ(?:\.get)?\(?\s*["']([A-Z][A-Z0-9_]+)["']"#,
        r"process\.env\.([A-Z][A-Z0-9_]+)",
        r#"os\.Getenv\(\s*"([A-Z][A-Z0-9_]+)"\s*\)"#,
        r#"Environment\.GetEnvironmentVariable\(\s*"([A-Z][A-Z0-9_]+)"\s*\)"#,
        r#"System\.getenv\(\s*"([A-Z][A-Z0-9_]+)"\s*\)"#,
    ];
    sources
        .iter()
        .filter_map(|pattern| Regex::new(pattern).ok())
        .collect()
});

/// One deployable or directory component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub languages: Vec<String>,
    pub files: usize,
    pub symbols: usize,
    pub dependencies: Vec<String>,
}

/// One HTTP interface (route) exposed by the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub id: String,
    pub kind: String,
    pub method: String,
    pub route: String,
    pub framework: String,
    pub handler: Option<String>,
    pub component: Option<String>,
    pub file: String,
    pub line: u32,
}

/// One column of a data entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataColumn {
    pub name: String,
    pub type_hint: String,
}

/// One data entity extracted from SQL migrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataEntity {
    pub id: String,
    pub name: String,
    pub columns: Vec<DataColumn>,
    pub file: String,
    pub line: u32,
    pub source: String,
}

/// One declared external package dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDependency {
    pub id: String,
    pub name: String,
    pub ecosystem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

/// One environment/configuration integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integration {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub file: String,
    pub line: u32,
}

/// One runtime entrypoint (route or `main`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entrypoint {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub file: String,
    pub line: u32,
}

/// One component dependency edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentDependency {
    pub from: String,
    pub to: String,
}

/// The architecture bundle document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureBundle {
    pub schema: String,
    pub components: Vec<Component>,
    pub interfaces: Vec<Interface>,
    pub data: Vec<DataEntity>,
    pub external_dependencies: Vec<ExternalDependency>,
    pub integrations: Vec<Integration>,
    pub entrypoints: Vec<Entrypoint>,
    pub dependency_edges: Vec<ComponentDependency>,
    /// Architecture rule results from `.coding/architecture.json`, when the graph was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<super::rules::RulesReport>,
    pub digest: String,
}

/// Build the architecture bundle from `graph` and the selected files.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one extraction pass; splitting hides the field mapping.
pub fn build(graph: &Graph, files: &BTreeMap<&str, &str>) -> ArchitectureBundle {
    let route_report = analyse(graph, &[AnalysisKind::Routes], files);
    let routes = route_report.routes.unwrap_or_default();

    let module_of_file: BTreeMap<String, String> = graph
        .edges
        .iter()
        .filter(|edge| {
            edge.kind == EdgeKind::Contains
                && edge.from.starts_with("module:")
                && edge.to.starts_with("file:")
        })
        .filter_map(|edge| {
            edge.to
                .strip_prefix("file:")
                .map(|file| (file.to_owned(), edge.from.clone()))
        })
        .collect();
    let mut files_by_module: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (file, module) in &module_of_file {
        files_by_module
            .entry(module.clone())
            .or_default()
            .push(file.clone());
    }
    let mut symbols_by_module: BTreeMap<String, usize> = BTreeMap::new();
    let mut languages_by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &graph.nodes {
        if matches!(node.kind, NodeKind::Symbol | NodeKind::Test)
            && let Some(path) = &node.path
            && let Some(module) = module_of_file.get(path)
        {
            *symbols_by_module.entry(module.clone()).or_insert(0) += 1;
        }
    }
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::File)
    {
        if let (Some(path), Some(language)) = (&node.path, &node.language)
            && let Some(module) = module_of_file.get(path)
        {
            languages_by_module
                .entry(module.clone())
                .or_default()
                .insert(language.clone());
        }
    }
    let mut module_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Imports {
            continue;
        }
        let (Some(from_file), Some(to_file)) = (
            edge.from.strip_prefix("file:"),
            edge.to.strip_prefix("file:"),
        ) else {
            continue;
        };
        let (Some(from_mod), Some(to_mod)) =
            (module_of_file.get(from_file), module_of_file.get(to_file))
        else {
            continue;
        };
        if from_mod != to_mod {
            module_deps
                .entry(from_mod.clone())
                .or_default()
                .insert(to_mod.clone());
        }
    }
    let manifest_dirs: BTreeSet<String> = files
        .keys()
        .filter_map(|path| {
            let base = path.rsplit('/').next().unwrap_or(path);
            let is_manifest = matches!(
                base,
                "Cargo.toml"
                    | "pyproject.toml"
                    | "package.json"
                    | "go.mod"
                    | "pom.xml"
                    | "build.gradle"
                    | "build.gradle.kts"
                    | "CMakeLists.txt"
            ) || has_extension(base, "csproj")
                || has_extension(base, "sln");
            if is_manifest {
                Some(
                    path.rsplit_once('/')
                        .map_or(String::new(), |(dir, _)| dir.to_owned()),
                )
            } else {
                None
            }
        })
        .collect();
    let mut components: Vec<Component> = Vec::new();
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Module)
    {
        let module_path = node.path.clone().unwrap_or_default();
        let files_here = files_by_module.get(&node.id).cloned().unwrap_or_default();
        let languages: Vec<String> = languages_by_module
            .get(&node.id)
            .map_or_else(Vec::new, |set| set.iter().cloned().collect());
        let kind = if manifest_dirs.contains(&module_path) {
            "component"
        } else {
            "directory"
        };
        components.push(Component {
            id: node.id.clone(),
            name: node.name.clone(),
            path: module_path,
            kind: kind.to_owned(),
            languages,
            files: files_here.len(),
            symbols: symbols_by_module.get(&node.id).copied().unwrap_or(0),
            dependencies: module_deps
                .get(&node.id)
                .map_or_else(Vec::new, |set| set.iter().cloned().collect()),
        });
    }
    components.sort_by(|a, b| a.id.cmp(&b.id));

    let mut interfaces: Vec<Interface> = routes
        .iter()
        .map(|route| Interface {
            id: format!("route:{}:{}", route.method, route.route),
            kind: "http".to_owned(),
            method: route.method.clone(),
            route: route.route.clone(),
            framework: route.framework.clone(),
            handler: route.handler.clone(),
            component: module_of_file.get(&route.file).cloned(),
            file: route.file.clone(),
            line: route.line,
        })
        .collect();
    interfaces
        .sort_by(|a, b| (a.id.as_str(), a.file.as_str()).cmp(&(b.id.as_str(), b.file.as_str())));
    interfaces.dedup_by(|a, b| a.id == b.id);

    let mut data: Vec<DataEntity> = Vec::new();
    for (path, text) in files {
        if !super::has_extension(path, "sql") {
            continue;
        }
        for table in parse_sql_tables(path, text) {
            if data.len() >= MAX_DATA_ENTITIES {
                break;
            }
            data.push(DataEntity {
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
                file: path.to_string(),
                line: table.line,
                source: "sql_migration".to_owned(),
            });
        }
    }
    data.sort_by(|a, b| {
        (a.id.as_str(), a.file.as_str(), a.line).cmp(&(b.id.as_str(), b.file.as_str(), b.line))
    });

    let mut external_dependencies: Vec<ExternalDependency> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Dependency)
        .map(|node| ExternalDependency {
            id: node.id.clone(),
            name: node.name.clone(),
            ecosystem: node
                .attrs
                .get("ecosystem")
                .cloned()
                .unwrap_or_else(|| "unknown".to_owned()),
            manifest: node.path.clone(),
        })
        .collect();
    external_dependencies.sort_by(|a, b| a.id.cmp(&b.id));

    let mut integrations: Vec<Integration> = Vec::new();
    let mut seen_integrations: BTreeSet<(String, String, u32)> = BTreeSet::new();
    for (path, text) in files {
        for line in scan_env_vars(path, text) {
            if integrations.len() >= MAX_INTEGRATIONS {
                break;
            }
            if seen_integrations.insert((line.name.clone(), path.to_string(), line.line)) {
                integrations.push(Integration {
                    id: format!("env:{}:{}:{}", line.name, path, line.line),
                    kind: "env_var".to_owned(),
                    name: line.name,
                    file: path.to_string(),
                    line: line.line,
                });
            }
        }
    }
    integrations.sort_by(|a, b| {
        (a.name.as_str(), a.file.as_str(), a.line).cmp(&(b.name.as_str(), b.file.as_str(), b.line))
    });

    let mut entrypoints: Vec<Entrypoint> = interfaces
        .iter()
        .map(|interface| Entrypoint {
            id: interface.id.clone(),
            name: format!("{} {}", interface.method, interface.route),
            kind: "route".to_owned(),
            file: interface.file.clone(),
            line: interface.line,
        })
        .collect();
    for node in graph.nodes.iter().filter(|node| {
        node.kind == NodeKind::Symbol
            && (node.name == "main" || node.qualified.as_deref() == Some("main"))
    }) {
        entrypoints.push(Entrypoint {
            id: format!("entrypoint:{}", node.id),
            name: node.qualified.clone().unwrap_or_else(|| node.name.clone()),
            kind: "main".to_owned(),
            file: node.path.clone().unwrap_or_default(),
            line: node.start_line.unwrap_or(0),
        });
    }
    entrypoints.sort_by(|a, b| a.id.cmp(&b.id));
    entrypoints.dedup_by(|a, b| a.id == b.id);

    let dependency_edges: Vec<ComponentDependency> = module_deps
        .iter()
        .flat_map(|(from, targets)| {
            targets.iter().map(move |to| ComponentDependency {
                from: from.clone(),
                to: to.clone(),
            })
        })
        .collect();
    let rules = Some(super::rules::evaluate_config(graph, files));
    let mut bundled = ArchitectureBundle {
        schema: ARCHITECTURE_SCHEMA.to_owned(),
        components,
        interfaces,
        data,
        external_dependencies,
        integrations,
        entrypoints,
        dependency_edges,
        rules,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&bundled) {
        bundled.digest = digest;
    }
    bundled
}

struct EnvHit {
    name: String,
    line: u32,
}

fn scan_env_vars(path: &str, text: &str) -> Vec<EnvHit> {
    let mut hits = Vec::new();
    for pattern in ENV_PATTERNS.iter() {
        for capture in pattern.captures_iter(text) {
            let Some(name) = capture.get(1) else {
                continue;
            };
            let offset = capture.get(0).map_or(0, |m| m.start());
            let line = u32::try_from(text[..offset].bytes().filter(|b| *b == b'\n').count() + 1)
                .unwrap_or(u32::MAX);
            hits.push(EnvHit {
                name: truncate(&collapse(name.as_str()), 120),
                line,
            });
        }
    }
    let _ = path;
    hits.sort_by(|a, b| (a.name.as_str(), a.line).cmp(&(b.name.as_str(), b.line)));
    hits.dedup_by(|a, b| a.name == b.name && a.line == b.line);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    #[test]
    fn architecture_bundle_reports_components_interfaces_data_and_integrations() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "crates/svc/Cargo.toml",
                "[package]\nname=\"svc\"\n[dependencies]\nserde=\"1\"\n",
            ),
            (
                "crates/svc/src/main.rs",
                "use crate::handlers::run;\npub fn main() { let url = std::env::var(\"DATABASE_URL\").ok(); run(); }\npub fn run() {}\n",
            ),
            (
                "crates/svc/src/handlers.rs",
                "pub fn setup() { axum::Router::new().route(\"/api/items\", get(list)); }\npub fn list() {}\n",
            ),
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY,\n  name text NOT NULL\n);\n",
            ),
        ];
        let tree = tree_of(&files);
        let selected = files.into_iter().collect::<BTreeMap<_, _>>();
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let bundle = build(&graph, &selected);
        assert_eq!(bundle.schema, "coding.architecture/1");
        assert!(bundle.components.iter().any(|c| c.path == "crates/svc"));
        assert!(bundle.interfaces.iter().any(|i| i.route == "/api/items"));
        assert_eq!(bundle.data.len(), 1);
        assert_eq!(bundle.data[0].name, "items");
        assert_eq!(bundle.data[0].columns.len(), 2);
        assert!(
            bundle
                .external_dependencies
                .iter()
                .any(|d| d.name == "serde")
        );
        assert!(bundle.integrations.iter().any(|i| i.name == "DATABASE_URL"));
        assert!(bundle.entrypoints.iter().any(|e| e.kind == "main"));
        assert_ne!(bundle.digest, "");
    }
}
