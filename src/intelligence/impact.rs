//! Change impact: given changed workspace paths, report affected knowledge (files, symbols,
//! components, routes, tests and BDD scenarios) using the code graph's static edges.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use super::{EdgeKind, Graph, IMPACT_SCHEMA, NodeKind, digest_value};

/// Reverse call/reference closure depth.
const MAX_CLOSURE_DEPTH: usize = 4;
/// The most nodes the reverse closure visits.
const MAX_CLOSURE_NODES: usize = 2_000;
/// The most items one affected list carries.
const MAX_AFFECTED_ITEMS: usize = 2_000;

/// Affected code elements grouped by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactAffected {
    pub files: Vec<String>,
    pub symbols: Vec<String>,
    pub components: Vec<String>,
    pub routes: Vec<String>,
    pub tests: Vec<String>,
    pub scenarios: Vec<String>,
}

/// Summary counts of an impact report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactCounts {
    pub changed_paths: usize,
    pub files: usize,
    pub symbols: usize,
    pub components: usize,
    pub routes: usize,
    pub tests: usize,
    pub scenarios: usize,
}

/// The impact report document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub schema: String,
    pub changed_paths: Vec<String>,
    pub affected: ImpactAffected,
    pub counts: ImpactCounts,
    pub truncated: bool,
    pub digest: String,
}

/// Compute affected elements for `changed` paths on `graph`.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one closure walk over the node kinds.
pub fn compute(graph: &Graph, changed: &[String]) -> ImpactReport {
    let changed: Vec<String> = changed
        .iter()
        .map(|path| path.trim().trim_matches('/').to_owned())
        .filter(|path| !path.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let matches_changed = |path: &str| -> bool {
        changed
            .iter()
            .any(|candidate| path == candidate || path.starts_with(&format!("{candidate}/")))
    };

    let mut files: BTreeSet<String> = BTreeSet::new();
    let mut seeds: BTreeSet<String> = BTreeSet::new();
    let mut components: BTreeSet<String> = BTreeSet::new();
    let mut routes: BTreeSet<String> = BTreeSet::new();
    let mut tests: BTreeSet<String> = BTreeSet::new();
    let mut scenarios: BTreeSet<String> = BTreeSet::new();
    let mut changed_scenario_paths: BTreeSet<String> = BTreeSet::new();

    for node in &graph.nodes {
        let Some(path) = node.path.as_deref() else {
            continue;
        };
        if !matches_changed(path) {
            continue;
        }
        match node.kind {
            NodeKind::File => {
                files.insert(node.id.clone());
            }
            NodeKind::Symbol => {
                seeds.insert(node.id.clone());
            }
            NodeKind::Test => {
                seeds.insert(node.id.clone());
                tests.insert(node.id.clone());
            }
            NodeKind::Route => {
                routes.insert(node.id.clone());
            }
            NodeKind::Scenario => {
                scenarios.insert(node.id.clone());
                changed_scenario_paths.insert(path.to_owned());
            }
            _ => {}
        }
    }

    // Reverse edges over Calls and Verifies; bounded breadth-first closure.
    let mut reverse_calls: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut reverse_imports: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Calls | EdgeKind::Verifies => {
                reverse_calls
                    .entry(edge.to.as_str())
                    .or_default()
                    .push(edge.from.as_str());
            }
            EdgeKind::Imports => {
                reverse_imports
                    .entry(edge.to.as_str())
                    .or_default()
                    .push(edge.from.as_str());
            }
            _ => {}
        }
    }
    let node_kind: BTreeMap<&str, NodeKind> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.kind))
        .collect();
    let node_path: BTreeMap<&str, &str> = graph
        .nodes
        .iter()
        .filter_map(|node| node.path.as_deref().map(|path| (node.id.as_str(), path)))
        .collect();

    let mut queue: VecDeque<(String, usize)> =
        seeds.iter().map(|id| (id.clone(), 0usize)).collect();
    let mut visited: BTreeSet<String> = seeds.clone();
    let mut truncated = false;
    while let Some((current, depth)) = queue.pop_front() {
        if depth >= MAX_CLOSURE_DEPTH {
            continue;
        }
        if let Some(callers) = reverse_calls.get(current.as_str()) {
            for caller in callers {
                if visited.len() >= MAX_CLOSURE_NODES {
                    truncated = true;
                    break;
                }
                if visited.insert((*caller).to_owned()) {
                    queue.push_back(((*caller).to_owned(), depth + 1));
                }
            }
        }
    }
    // Reverse import closure over files (one hop, then imported-file owners).
    let file_seeds: Vec<String> = seeds
        .iter()
        .filter_map(|id| {
            node_path
                .get(id.as_str())
                .map(|path| format!("file:{path}"))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .chain(files.iter().cloned())
        .collect();
    for file_id in &file_seeds {
        if let Some(importers) = reverse_imports.get(file_id.as_str()) {
            for importer in importers {
                files.insert((*importer).to_owned());
            }
        }
    }
    for id in &visited {
        match node_kind.get(id.as_str()).copied() {
            Some(NodeKind::Test) => {
                tests.insert(id.clone());
            }
            Some(NodeKind::Symbol) => {
                seeds.insert(id.clone());
            }
            Some(NodeKind::Scenario) => {
                scenarios.insert(id.clone());
            }
            _ => {}
        }
        if let Some(path) = node_path.get(id.as_str())
            && matches_changed(path)
        {
            files.insert(format!("file:{path}"));
        }
    }

    // Scenarios linked to affected tests (scenario → test via Verifies).
    let tests_set: BTreeSet<&str> = tests.iter().map(String::as_str).collect();
    for edge in &graph.edges {
        if edge.kind == EdgeKind::Verifies && tests_set.contains(edge.to.as_str()) {
            scenarios.insert(edge.from.clone());
        }
    }

    // Routes whose handler is an affected symbol or whose file is affected.
    let affected_node_ids: BTreeSet<&str> = visited
        .iter()
        .chain(seeds.iter())
        .chain(files.iter())
        .map(String::as_str)
        .collect();
    for edge in graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::RouteHandler)
    {
        if affected_node_ids.contains(edge.to.as_str()) {
            routes.insert(edge.from.clone());
        }
    }
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Route)
    {
        if node.path.as_deref().is_some_and(matches_changed) {
            routes.insert(node.id.clone());
        }
    }

    // Components: modules owning affected files, routes, symbols or tests.
    let module_of_file: BTreeMap<&str, &str> = graph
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
                .map(|file| (file, edge.from.as_str()))
        })
        .collect();
    let mut affected_paths: BTreeSet<String> = changed.iter().cloned().collect();
    for id in affected_node_ids {
        if let Some(path) = node_path.get(id) {
            affected_paths.insert((*path).to_owned());
        }
    }
    for path in &affected_paths {
        if let Some(module) = module_of_file.get(path.as_str()) {
            components.insert((*module).to_owned());
        }
    }

    let affected = ImpactAffected {
        files: bounded(files),
        symbols: bounded(seeds),
        components: bounded(components),
        routes: bounded(routes),
        tests: bounded(tests),
        scenarios: bounded(scenarios),
    };
    let counts = ImpactCounts {
        changed_paths: changed.len(),
        files: affected.files.len(),
        symbols: affected.symbols.len(),
        components: affected.components.len(),
        routes: affected.routes.len(),
        tests: affected.tests.len(),
        scenarios: affected.scenarios.len(),
    };
    let _ = changed_scenario_paths;
    let mut report = ImpactReport {
        schema: IMPACT_SCHEMA.to_owned(),
        changed_paths: changed,
        affected,
        counts,
        truncated,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn bounded(set: BTreeSet<String>) -> Vec<String> {
    let mut list: Vec<String> = set.into_iter().collect();
    list.truncate(MAX_AFFECTED_ITEMS);
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    #[test]
    fn impact_walks_callers_tests_scenarios_and_routes() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "src/lib.rs",
                "pub fn leaf() {}\npub fn middle() { leaf(); }\npub fn handler() { middle(); }\npub fn setup() { axum::Router::new().route(\"/api/x\", get(handler)); }\n",
            ),
            ("tests/test_flow.rs", "fn test_flow1() { middle(); }\n"),
            (
                "specs/flow.feature",
                "Feature: flow\n  @verify=FLOW.1\n  Scenario: works\n    Given a\n    Then b\n",
            ),
        ];
        let tree = tree_of(&files);
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let report = compute(&graph, &["src/lib.rs".to_owned()]);
        assert_eq!(report.schema, "coding.impact/1");
        assert!(report.affected.symbols.iter().any(|id| id.contains("leaf")));
        assert!(
            report
                .affected
                .symbols
                .iter()
                .any(|id| id.contains("handler"))
        );
        assert!(
            report
                .affected
                .tests
                .iter()
                .any(|id| id.contains("test_flow1"))
        );
        assert!(
            report
                .affected
                .routes
                .iter()
                .any(|id| id.contains("/api/x"))
        );
        assert!(
            report
                .affected
                .scenarios
                .iter()
                .any(|id| id.contains("FLOW.1"))
        );
        assert_ne!(report.digest, "");
    }
}
