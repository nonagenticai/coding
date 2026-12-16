//! Graph analyses: module dependency cycles and coupling, API route inventory, dead-code
//! candidates, and boundary-rule violations. Every result is a computed fact with its method
//! stated; nothing is a judgement.

use std::collections::{BTreeMap, BTreeSet};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use super::{Confidence, EdgeKind, Graph, NodeKind, digest_value};

/// Schema identifier of the analyses report.
pub const ANALYSES_SCHEMA: &str = "coding.analyses/1";
/// The most dead-code candidates one report lists.
const MAX_DEAD_CANDIDATES: usize = 200;
/// The most routes one report lists.
const MAX_ROUTES: usize = 2_000;

/// One graph analysis to compute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisKind {
    Cycles,
    Coupling,
    Routes,
    DeadCode,
    Boundaries,
}

impl AnalysisKind {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cycles => "cycles",
            Self::Coupling => "coupling",
            Self::Routes => "routes",
            Self::DeadCode => "dead_code",
            Self::Boundaries => "boundaries",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "cycles" => Self::Cycles,
            "coupling" => Self::Coupling,
            "routes" => Self::Routes,
            "dead_code" => Self::DeadCode,
            "boundaries" => Self::Boundaries,
            _ => return None,
        })
    }
}

/// Strongly connected module cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CyclesReport {
    pub method: String,
    pub modules: usize,
    pub edges: usize,
    pub cycles: Vec<Vec<String>>,
}

/// Afferent/efferent coupling of one module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleCoupling {
    pub module: String,
    pub files: usize,
    pub symbols: usize,
    pub afferent: usize,
    pub efferent: usize,
    /// `efferent / (afferent + efferent)` in thousandths; `0` when both are zero.
    pub instability_permille: u32,
}

/// One API route found in the code graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFact {
    pub method: String,
    pub route: String,
    pub framework: String,
    pub handler: Option<String>,
    pub handler_id: Option<String>,
    pub file: String,
    pub line: u32,
}

/// Dead-code candidates (unreferenced symbols).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadCodeReport {
    pub method: String,
    pub candidates: Vec<DeadCandidate>,
    pub total: usize,
    pub truncated: bool,
}

/// One symbol with no inbound call or route reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadCandidate {
    pub id: String,
    pub name: String,
    pub qualified: Option<String>,
    pub path: String,
    pub kind: String,
    pub line: Option<u32>,
    pub reason: String,
}

/// A boundary-rule violation between two modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryViolation {
    pub rule: String,
    pub from_module: String,
    pub to_module: String,
    pub from_file: String,
    pub to_file: String,
}

/// Result of checking `.coding/architecture.json` boundary rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundariesReport {
    pub method: String,
    pub config_found: bool,
    pub rules_checked: usize,
    pub violations: Vec<BoundaryViolation>,
}

/// The combined analyses report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysesReport {
    pub schema: String,
    pub requested: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycles: Option<CyclesReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coupling: Option<Vec<ModuleCoupling>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<RouteFact>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_code: Option<DeadCodeReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundaries: Option<BoundariesReport>,
    pub truncated: bool,
    pub digest: String,
}

/// Compute the requested analyses over `graph`.
#[must_use]
pub fn analyse(
    graph: &Graph,
    requested: &[AnalysisKind],
    files: &BTreeMap<&str, &str>,
) -> AnalysesReport {
    let mut report = AnalysesReport {
        schema: ANALYSES_SCHEMA.to_owned(),
        requested: requested
            .iter()
            .map(|kind| kind.as_str().to_owned())
            .collect(),
        cycles: None,
        coupling: None,
        routes: None,
        dead_code: None,
        boundaries: None,
        truncated: graph.truncated,
        digest: String::new(),
    };
    let module_of = module_of_files(graph);
    let module_edges = module_edges(graph, &module_of);
    for kind in requested {
        match kind {
            AnalysisKind::Cycles => {
                report.cycles = Some(cycles(&module_edges));
            }
            AnalysisKind::Coupling => {
                report.coupling = Some(coupling(graph, &module_of, &module_edges));
            }
            AnalysisKind::Routes => {
                report.routes = Some(routes(graph));
            }
            AnalysisKind::DeadCode => {
                let dead = dead_code(graph);
                report.truncated |= dead.truncated;
                report.dead_code = Some(dead);
            }
            AnalysisKind::Boundaries => {
                report.boundaries = Some(boundaries(graph, &module_of, files));
            }
        }
    }
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn module_of_files(graph: &Graph) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for edge in &graph.edges {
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

fn module_edges(graph: &Graph, module_of: &BTreeMap<String, String>) -> BTreeSet<(String, String)> {
    let mut edges = BTreeSet::new();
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
        let (Some(from_mod), Some(to_mod)) = (module_of.get(from_file), module_of.get(to_file))
        else {
            continue;
        };
        if from_mod != to_mod {
            edges.insert((from_mod.clone(), to_mod.clone()));
        }
    }
    edges
}

fn cycles(edges: &BTreeSet<(String, String)>) -> CyclesReport {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (from, to) in edges {
        nodes.insert(from.clone());
        nodes.insert(to.clone());
        adjacency.entry(from.clone()).or_default().push(to.clone());
    }
    for list in adjacency.values_mut() {
        list.sort();
    }
    let mut index = 0usize;
    let mut indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut low: BTreeMap<String, usize> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut on_stack: BTreeSet<String> = BTreeSet::new();
    let mut components: Vec<Vec<String>> = Vec::new();
    for node in &nodes {
        if !indices.contains_key(node) {
            strong_connect(
                node,
                &adjacency,
                &mut index,
                &mut indices,
                &mut low,
                &mut stack,
                &mut on_stack,
                &mut components,
            );
        }
    }
    let mut cycles: Vec<Vec<String>> = components
        .into_iter()
        .filter(|component| component.len() > 1)
        .map(|mut component| {
            component.sort();
            component
        })
        .collect();
    cycles.sort();
    CyclesReport {
        method: "tarjan_scc_over_module_import_edges".to_owned(),
        modules: nodes.len(),
        edges: edges.len(),
        cycles,
    }
}

#[allow(clippy::too_many_arguments)] // reason: Tarjan's four parallel arrays are clearer explicit.
fn strong_connect(
    node: &str,
    adjacency: &BTreeMap<String, Vec<String>>,
    index: &mut usize,
    indices: &mut BTreeMap<String, usize>,
    low: &mut BTreeMap<String, usize>,
    stack: &mut Vec<String>,
    on_stack: &mut BTreeSet<String>,
    components: &mut Vec<Vec<String>>,
) {
    indices.insert(node.to_owned(), *index);
    low.insert(node.to_owned(), *index);
    *index += 1;
    stack.push(node.to_owned());
    on_stack.insert(node.to_owned());
    if let Some(targets) = adjacency.get(node) {
        for target in targets {
            if !indices.contains_key(target) {
                strong_connect(
                    target, adjacency, index, indices, low, stack, on_stack, components,
                );
                let low_target = low.get(target).copied().unwrap_or(*index);
                let entry = low.entry(node.to_owned()).or_insert(*index);
                *entry = (*entry).min(low_target);
            } else if on_stack.contains(target) {
                let index_target = indices.get(target).copied().unwrap_or(*index);
                let entry = low.entry(node.to_owned()).or_insert(*index);
                *entry = (*entry).min(index_target);
            }
        }
    }
    if low.get(node) == indices.get(node) {
        let mut component = Vec::new();
        while let Some(top) = stack.pop() {
            on_stack.remove(&top);
            component.push(top.clone());
            if top == node {
                break;
            }
        }
        components.push(component);
    }
}

fn coupling(
    graph: &Graph,
    module_of: &BTreeMap<String, String>,
    edges: &BTreeSet<(String, String)>,
) -> Vec<ModuleCoupling> {
    let mut files_by_module: BTreeMap<String, usize> = BTreeMap::new();
    for module in module_of.values() {
        *files_by_module.entry(module.clone()).or_insert(0) += 1;
    }
    let mut symbols_by_module: BTreeMap<String, usize> = BTreeMap::new();
    for node in &graph.nodes {
        if matches!(node.kind, NodeKind::Symbol | NodeKind::Test)
            && let Some(path) = &node.path
            && let Some(module) = module_of.get(path)
        {
            *symbols_by_module.entry(module.clone()).or_insert(0) += 1;
        }
    }
    let mut afferent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut efferent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (from, to) in edges {
        efferent.entry(from.clone()).or_default().insert(to.clone());
        afferent.entry(to.clone()).or_default().insert(from.clone());
    }
    let mut modules: BTreeSet<String> = files_by_module.keys().cloned().collect();
    modules.extend(efferent.keys().cloned());
    modules.extend(afferent.keys().cloned());
    modules
        .into_iter()
        .map(|module| {
            let aff = afferent.get(&module).map_or(0, BTreeSet::len);
            let eff = efferent.get(&module).map_or(0, BTreeSet::len);
            let total = aff + eff;
            let instability = if total == 0 {
                0
            } else {
                eff.checked_mul(1000)
                    .and_then(|value| value.checked_div(total))
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(0)
            };
            ModuleCoupling {
                files: files_by_module.get(&module).copied().unwrap_or(0),
                symbols: symbols_by_module.get(&module).copied().unwrap_or(0),
                module: module.clone(),
                afferent: aff,
                efferent: eff,
                instability_permille: instability,
            }
        })
        .collect()
}

fn routes(graph: &Graph) -> Vec<RouteFact> {
    let handler_of: BTreeMap<&str, (&str, Option<&str>)> = graph
        .edges
        .iter()
        .filter(|edge| {
            edge.kind == EdgeKind::RouteHandler && edge.confidence != Confidence::Candidate
        })
        .filter_map(|edge| {
            let target = graph.nodes.iter().find(|node| node.id == edge.to)?;
            Some((
                edge.from.as_str(),
                (
                    target.qualified.as_deref().unwrap_or(&target.name),
                    Some(target.id.as_str()),
                ),
            ))
        })
        .collect();
    let mut facts: Vec<RouteFact> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Route)
        .map(|node| {
            let mapped = handler_of.get(node.id.as_str());
            RouteFact {
                method: node.attrs.get("method").cloned().unwrap_or_default(),
                route: node.attrs.get("route").cloned().unwrap_or_default(),
                framework: node.attrs.get("framework").cloned().unwrap_or_default(),
                handler: mapped
                    .map(|(name, _)| (*name).to_owned())
                    .or_else(|| node.attrs.get("handler").cloned()),
                handler_id: mapped.and_then(|(_, id)| id.map(str::to_owned)),
                file: node.path.clone().unwrap_or_default(),
                line: node.start_line.unwrap_or(0),
            }
        })
        .collect();
    facts.sort_by(|a, b| {
        (a.route.as_str(), a.method.as_str(), a.file.as_str()).cmp(&(
            b.route.as_str(),
            b.method.as_str(),
            b.file.as_str(),
        ))
    });
    facts.truncate(MAX_ROUTES);
    facts
}

fn dead_code(graph: &Graph) -> DeadCodeReport {
    let mut inbound: BTreeSet<&str> = BTreeSet::new();
    for edge in &graph.edges {
        if matches!(
            edge.kind,
            EdgeKind::Calls | EdgeKind::RouteHandler | EdgeKind::Verifies
        ) && edge.confidence != Confidence::Candidate
        {
            inbound.insert(edge.to.as_str());
        }
    }
    let mut candidates: Vec<DeadCandidate> = Vec::new();
    let mut total = 0usize;
    for node in &graph.nodes {
        if node.kind != NodeKind::Symbol {
            continue;
        }
        if inbound.contains(node.id.as_str()) {
            continue;
        }
        let name = node.name.as_str();
        if matches!(
            name,
            "main"
                | "new"
                | "default"
                | "init"
                | "open"
                | "close"
                | "drop"
                | "fmt"
                | "from"
                | "run"
                | "serve"
        ) || name.starts_with("test")
        {
            continue;
        }
        // A method on a trait impl or a library entrypoint may be called through a trait object;
        // the report labels candidates, it does not delete or judge.
        total += 1;
        if candidates.len() < MAX_DEAD_CANDIDATES {
            candidates.push(DeadCandidate {
                id: node.id.clone(),
                name: node.name.clone(),
                qualified: node.qualified.clone(),
                path: node.path.clone().unwrap_or_default(),
                kind: node
                    .attrs
                    .get("symbol_kind")
                    .cloned()
                    .unwrap_or_else(|| "symbol".to_owned()),
                line: node.start_line,
                reason: "no_inbound_call_or_route_reference".to_owned(),
            });
        }
    }
    candidates.sort_by(|a, b| a.id.cmp(&b.id));
    DeadCodeReport {
        method: "static_reverse_reference_scan".to_owned(),
        truncated: total > candidates.len(),
        total,
        candidates,
    }
}

#[derive(Debug, Deserialize)]
struct BoundaryConfig {
    #[serde(default)]
    rules: Vec<BoundaryRule>,
}

#[derive(Debug, Deserialize)]
struct BoundaryRule {
    #[serde(default)]
    name: Option<String>,
    from: String,
    #[serde(default)]
    forbid: Vec<String>,
}

fn boundaries(
    graph: &Graph,
    module_of: &BTreeMap<String, String>,
    files: &BTreeMap<&str, &str>,
) -> BoundariesReport {
    let Some(raw) = files.get(".coding/architecture.json") else {
        return BoundariesReport {
            method: "glob_rule_check_over_module_import_edges".to_owned(),
            config_found: false,
            rules_checked: 0,
            violations: Vec::new(),
        };
    };
    let Ok(config) = serde_json::from_str::<BoundaryConfig>(raw) else {
        return BoundariesReport {
            method: "glob_rule_check_over_module_import_edges".to_owned(),
            config_found: true,
            rules_checked: 0,
            violations: Vec::new(),
        };
    };
    let mut rules_checked = 0usize;
    let mut violations: Vec<BoundaryViolation> = Vec::new();
    for rule in &config.rules {
        let Some(from_set) = compile_globs(std::slice::from_ref(&rule.from)) else {
            continue;
        };
        let Some(forbid_set) = compile_globs(&rule.forbid) else {
            continue;
        };
        rules_checked += 1;
        let label = rule
            .name
            .clone()
            .unwrap_or_else(|| format!("{} !-> {:?}", rule.from, rule.forbid));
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
            let (Some(from_mod), Some(to_mod)) = (module_of.get(from_file), module_of.get(to_file))
            else {
                continue;
            };
            if from_mod == to_mod {
                continue;
            }
            let from_label = module_label(from_mod);
            let to_label = module_label(to_mod);
            if from_set.is_match(from_label) && forbid_set.is_match(to_label) {
                violations.push(BoundaryViolation {
                    rule: label.clone(),
                    from_module: from_mod.clone(),
                    to_module: to_mod.clone(),
                    from_file: from_file.to_owned(),
                    to_file: to_file.to_owned(),
                });
            }
        }
    }
    violations.sort_by(|a, b| {
        (a.from_file.as_str(), a.to_file.as_str(), a.rule.as_str()).cmp(&(
            b.from_file.as_str(),
            b.to_file.as_str(),
            b.rule.as_str(),
        ))
    });
    violations.dedup();
    BoundariesReport {
        method: "glob_rule_check_over_module_import_edges".to_owned(),
        config_found: true,
        rules_checked,
        violations,
    }
}

fn module_label(id: &str) -> &str {
    id.strip_prefix("module:").unwrap_or(id)
}

fn compile_globs(patterns: &[String]) -> Option<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern).ok()?);
    }
    builder.build().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    fn fixture() -> (crate::workspace::Tree, BTreeMap<&'static str, &'static str>) {
        let files: Vec<(&'static str, &'static str)> = vec![
            ("a/Cargo.toml", "[package]\nname=\"a\"\n"),
            ("a/src/a.rs", "use crate::b::b;\npub fn alpha() { b(); }\n"),
            (
                "a/src/a_api.rs",
                "pub fn handler() { alpha(); }\npub fn setup() { axum::Router::new().route(\"/x\", get(handler)); }\n",
            ),
            ("b/Cargo.toml", "[package]\nname=\"b\"\n"),
            (
                "b/src/b.rs",
                "use crate::a::alpha;\npub fn b() { alpha(); }\n",
            ),
            ("b/src/unused.rs", "pub fn never_called() {}\n"),
            (
                "specs/x.feature",
                "Feature: x\n\n  @verify=AX.1\n  Scenario: x works\n    Given a\n    Then b\n",
            ),
            ("tests/test_x.rs", "fn test_ax1() {}\n"),
        ];
        let tree = tree_of(&files);
        let selected = files.into_iter().collect();
        (tree, selected)
    }

    #[test]
    fn analyses_report_cycles_coupling_routes_and_dead_code() {
        let (tree, selected) = fixture();
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let report = analyse(
            &graph,
            &[
                AnalysisKind::Cycles,
                AnalysisKind::Coupling,
                AnalysisKind::Routes,
                AnalysisKind::DeadCode,
                AnalysisKind::Boundaries,
            ],
            &selected,
        );
        let cycles = report.cycles.expect("cycles");
        assert!(
            cycles.cycles.iter().any(|cycle| cycle.len() >= 2),
            "expected a module cycle: {:?}",
            cycles.cycles
        );
        let coupling = report.coupling.expect("coupling");
        assert!(coupling.iter().any(|m| m.efferent > 0));
        let routes = report.routes.expect("routes");
        assert!(routes.iter().any(|r| r.route == "/x" && r.method == "GET"));
        let dead = report.dead_code.expect("dead");
        assert!(dead.candidates.iter().any(|c| c.name == "never_called"));
        assert_ne!(report.digest, "");
    }

    #[test]
    fn boundaries_refuse_forbidden_module_imports() {
        let (tree, selected) = fixture();
        let mut selected = selected;
        selected.insert(
            ".coding/architecture.json",
            r#"{"rules":[{"name":"no-b-to-a","from":"b","forbid":["a"]}]}"#,
        );
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let report = analyse(&graph, &[AnalysisKind::Boundaries], &selected);
        let boundaries = report.boundaries.expect("boundaries");
        assert!(boundaries.config_found);
        assert_eq!(boundaries.rules_checked, 1);
        assert!(
            boundaries
                .violations
                .iter()
                .any(|v| v.from_module == "module:b" && v.to_module == "module:a"),
            "expected b -> a violation: {:?}",
            boundaries.violations
        );
    }
}
