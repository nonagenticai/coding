//! Architecture rules over the code graph: `no_import`, `layers`, `no_cycles` and
//! `max_fan_out`.
//!
//! Every rule is evaluated over the same deterministic import edges the graph reports and
//! returns one of three states: `pass`, `fail` (with bounded offending edges) or `not_computed`
//! (with a reason such as an invalid rule or a truncated graph). A rule that could not be
//! evaluated never reports `pass`.

use std::collections::{BTreeMap, BTreeSet};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::workspace::Tree;

use super::imports::ImportResolutionIssue;
use super::{EdgeKind, Graph, Scope, digest_value, graph, truncate};

/// Schema identifier of the architecture-rules report.
pub const RULES_SCHEMA: &str = "coding.architecture_rules/1";
/// The most offending edges one rule lists.
pub const MAX_RULE_OFFENDING_EDGES: usize = 200;
/// The most cycles one `no_cycles` rule lists.
pub const MAX_RULE_CYCLES: usize = 100;

/// One named layer: an ordered set of module/file glob patterns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LayerSpec {
    /// Human layer name.
    pub name: String,
    /// Glob patterns matching the layer's units (module labels or file paths).
    pub patterns: Vec<String>,
}

/// One architecture rule request object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Optional rule label; defaults to a deterministic description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Rule kind: `no_import`, `layers`, `no_cycles` or `max_fan_out`.
    pub kind: String,
    /// `no_import` source unit globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<String>,
    /// `no_import` forbidden target unit globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbid: Vec<String>,
    /// `layers` ordered top-to-bottom; imports may only go to the same or a lower layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<LayerSpec>,
    /// `max_fan_out` maximum distinct outbound import units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    /// Unit granularity: `module` (default) or `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// One graph import edge that violates a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOffendingEdge {
    /// Source unit (module label or file path).
    pub from: String,
    /// Target unit (module label or file path).
    pub to: String,
    /// Source file of the underlying graph import edge, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<String>,
    /// Target file of the underlying graph import edge, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_file: Option<String>,
    /// Graph edge path attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Graph edge line attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// The result of evaluating one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvaluation {
    /// Zero-based position in the request/config.
    pub index: usize,
    /// Rule label.
    pub name: String,
    /// Rule kind as requested.
    pub kind: String,
    /// `pass`, `fail` or `not_computed`.
    pub status: String,
    /// Why the rule was not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unit granularity used.
    pub unit: String,
    /// Import edges examined.
    pub checked_edges: u64,
    /// Total offending edges before the list cap.
    pub offending_total: u64,
    /// Bounded offending edges.
    pub offending_edges: Vec<RuleOffendingEdge>,
    /// Units exceeding the fan-out threshold (`max_fan_out`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violating_units: Vec<String>,
    /// Strongly connected components (`no_cycles`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cycles: Vec<Vec<String>>,
    /// Whether a rule cap truncated the offending list or cycles.
    pub truncated: bool,
}

/// The combined architecture-rules report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Digest of the graph the rules ran over.
    pub graph_digest: String,
    /// Whether the graph itself was truncated at a cap.
    pub graph_truncated: bool,
    /// Per-rule evaluations in request order.
    pub rules: Vec<RuleEvaluation>,
    /// Number of rules that passed.
    pub passed: u64,
    /// Number of rules that failed.
    pub failed: u64,
    /// Number of rules not computed.
    pub not_computed: u64,
    /// Total offending edges across rules before caps.
    pub offending_total: u64,
    /// Whether any rule or the graph was truncated.
    pub truncated: bool,
    /// Configuration or scope error, when config rules could not be loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
    /// Content digest without this field.
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnitEdge {
    from_unit: String,
    to_unit: String,
    from_file: String,
    to_file: String,
    path: Option<String>,
    line: Option<u32>,
}

impl UnitEdge {
    fn offending(&self) -> RuleOffendingEdge {
        RuleOffendingEdge {
            from: self.from_unit.clone(),
            to: self.to_unit.clone(),
            from_file: Some(self.from_file.clone()),
            to_file: Some(self.to_file.clone()),
            path: self.path.clone(),
            line: self.line,
        }
    }
}

/// Evaluate `rules` against the import edges of `graph`.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: four rule evaluators share one normalized edge table.
pub fn evaluate(graph: &Graph, rules: &[RuleSpec]) -> RulesReport {
    let file_module = module_of_files(graph);
    let mut module_edges: Vec<UnitEdge> = Vec::new();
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
        let Some(from_module) = file_module.get(from_file) else {
            continue;
        };
        let Some(to_module) = file_module.get(to_file) else {
            continue;
        };
        if from_module == to_module {
            continue;
        }
        module_edges.push(UnitEdge {
            from_unit: from_module.clone(),
            to_unit: to_module.clone(),
            from_file: from_file.to_owned(),
            to_file: to_file.to_owned(),
            path: edge.path.clone(),
            line: edge.line,
        });
    }
    module_edges.sort_by(|a, b| {
        (
            a.from_unit.as_str(),
            a.to_unit.as_str(),
            a.from_file.as_str(),
            a.to_file.as_str(),
            a.path.as_deref(),
            a.line,
        )
            .cmp(&(
                b.from_unit.as_str(),
                b.to_unit.as_str(),
                b.from_file.as_str(),
                b.to_file.as_str(),
                b.path.as_deref(),
                b.line,
            ))
    });
    module_edges.dedup();

    let mut file_edges: Vec<UnitEdge> = graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::Imports)
        .filter_map(|edge| {
            let from_file = edge.from.strip_prefix("file:")?;
            let to_file = edge.to.strip_prefix("file:")?;
            if from_file == to_file {
                return None;
            }
            Some(UnitEdge {
                from_unit: from_file.to_owned(),
                to_unit: to_file.to_owned(),
                from_file: from_file.to_owned(),
                to_file: to_file.to_owned(),
                path: edge.path.clone(),
                line: edge.line,
            })
        })
        .collect();
    file_edges.sort_by(|a, b| {
        (
            a.from_unit.as_str(),
            a.to_unit.as_str(),
            a.path.as_deref(),
            a.line,
        )
            .cmp(&(
                b.from_unit.as_str(),
                b.to_unit.as_str(),
                b.path.as_deref(),
                b.line,
            ))
    });
    file_edges.dedup();

    let mut evaluations = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let (unit_name, edges) = match rule.unit.as_deref().unwrap_or("module") {
            "file" => ("file", &file_edges),
            "module" | "" => ("module", &module_edges),
            other => {
                let name = rule_name(rule, index);
                evaluations.push(not_computed(
                    index,
                    name,
                    rule,
                    other.to_owned(),
                    "invalid_unit",
                ));
                continue;
            }
        };
        let mut evaluation = match rule.kind.as_str() {
            "no_import" => evaluate_no_import(index, rule, unit_name, edges, graph.truncated),
            "layers" => evaluate_layers(index, rule, unit_name, edges, graph.truncated),
            "no_cycles" => evaluate_no_cycles(index, rule, unit_name, edges, graph.truncated),
            "max_fan_out" => evaluate_max_fan_out(index, rule, unit_name, edges, graph.truncated),
            other => {
                let mut evaluation = not_computed(
                    index,
                    rule_name(rule, index),
                    rule,
                    unit_name.to_owned(),
                    "unknown_rule_kind",
                );
                other.clone_into(&mut evaluation.kind);
                evaluation
            }
        };
        if evaluation.status == "pass"
            && let Some(reason) =
                rule_import_issue_reason(rule, unit_name, &graph.import_issues, &file_module)
        {
            "not_computed".clone_into(&mut evaluation.status);
            evaluation.reason = Some(reason);
        }
        evaluations.push(evaluation);
    }

    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut not_computed_count = 0u64;
    let mut offending_total = 0u64;
    let mut truncated = graph.truncated;
    for rule in &evaluations {
        match rule.status.as_str() {
            "pass" => passed += 1,
            "fail" => failed += 1,
            _ => not_computed_count += 1,
        }
        offending_total = offending_total.saturating_add(rule.offending_total);
        truncated |= rule.truncated;
    }
    let mut report = RulesReport {
        schema: RULES_SCHEMA.to_owned(),
        method: "graph_import_edges_over_modules_or_files".to_owned(),
        graph_digest: graph.digest.clone(),
        graph_truncated: graph.truncated,
        rules: evaluations,
        passed,
        failed,
        not_computed: not_computed_count,
        offending_total,
        truncated,
        config_error: None,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn rule_import_issue_reason(
    rule: &RuleSpec,
    unit: &str,
    issues: &[ImportResolutionIssue],
    file_module: &BTreeMap<String, String>,
) -> Option<String> {
    if issues.is_empty() {
        return None;
    }
    let in_scope = |importer: &str| -> bool {
        match rule.kind.as_str() {
            "no_import" => {
                compile_globs(&rule.from).is_some_and(|set| matches_unit(&set, importer))
            }
            "layers" => rule.layers.iter().any(|layer| {
                compile_globs(&layer.patterns).is_some_and(|set| matches_unit(&set, importer))
            }),
            _ => true,
        }
    };
    for issue in issues {
        let importer = if unit == "file" {
            issue.path.as_str()
        } else {
            file_module
                .get(&issue.path)
                .map_or(issue.path.as_str(), String::as_str)
        };
        if in_scope(importer) {
            let location = match issue.line {
                Some(line) => format!("{}:{line}", issue.path),
                None => issue.path.clone(),
            };
            let reason = format!("{}: {} ({location})", issue.kind, issue.reason);
            return Some(truncate(&reason, 500));
        }
    }
    None
}

fn rule_name(rule: &RuleSpec, index: usize) -> String {
    rule.name
        .clone()
        .unwrap_or_else(|| format!("{}#{index}", rule.kind))
}

fn not_computed(
    index: usize,
    name: String,
    rule: &RuleSpec,
    unit: String,
    reason: &str,
) -> RuleEvaluation {
    RuleEvaluation {
        index,
        name,
        kind: rule.kind.clone(),
        status: "not_computed".to_owned(),
        reason: Some(reason.to_owned()),
        unit,
        checked_edges: 0,
        offending_total: 0,
        offending_edges: Vec::new(),
        violating_units: Vec::new(),
        cycles: Vec::new(),
        truncated: false,
    }
}

fn matches_unit(set: &GlobSet, unit: &str) -> bool {
    set.is_match(unit) || set.is_match(unit.strip_prefix("module:").unwrap_or(unit))
}

fn compile_globs(patterns: &[String]) -> Option<GlobSet> {
    if patterns.is_empty() {
        return None;
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern).ok()?);
    }
    builder.build().ok()
}

fn evaluate_no_import(
    index: usize,
    rule: &RuleSpec,
    unit: &str,
    edges: &[UnitEdge],
    graph_truncated: bool,
) -> RuleEvaluation {
    let name = rule_name(rule, index);
    let (Some(from_set), Some(forbid_set)) =
        (compile_globs(&rule.from), compile_globs(&rule.forbid))
    else {
        return not_computed(index, name, rule, unit.to_owned(), "invalid_rule");
    };
    let mut offending_edges = Vec::new();
    let mut offending_total = 0u64;
    for edge in edges {
        if matches_unit(&from_set, &edge.from_unit) && matches_unit(&forbid_set, &edge.to_unit) {
            offending_total += 1;
            if offending_edges.len() < MAX_RULE_OFFENDING_EDGES {
                offending_edges.push(edge.offending());
            }
        }
    }
    finish_evaluation(
        index,
        name,
        rule,
        unit,
        edges.len(),
        offending_total,
        offending_edges,
        Vec::new(),
        Vec::new(),
        graph_truncated,
    )
}

fn evaluate_layers(
    index: usize,
    rule: &RuleSpec,
    unit: &str,
    edges: &[UnitEdge],
    graph_truncated: bool,
) -> RuleEvaluation {
    let name = rule_name(rule, index);
    if rule.layers.is_empty() {
        return not_computed(index, name, rule, unit.to_owned(), "invalid_rule");
    }
    let mut compiled: Vec<GlobSet> = Vec::with_capacity(rule.layers.len());
    for layer in &rule.layers {
        let Some(set) = compile_globs(&layer.patterns) else {
            return not_computed(index, name, rule, unit.to_owned(), "invalid_glob");
        };
        compiled.push(set);
    }
    let layer_of = |unit_name: &str| -> Option<usize> {
        compiled.iter().position(|set| matches_unit(set, unit_name))
    };
    let mut offending_edges = Vec::new();
    let mut offending_total = 0u64;
    let mut offending_units: BTreeSet<String> = BTreeSet::new();
    for edge in edges {
        let (Some(from_layer), Some(to_layer)) =
            (layer_of(&edge.from_unit), layer_of(&edge.to_unit))
        else {
            continue;
        };
        // Layers are listed top-to-bottom: an import into a strictly higher layer is a violation.
        if to_layer < from_layer {
            offending_total += 1;
            offending_units.insert(format!("{} -> {}", edge.from_unit, edge.to_unit));
            if offending_edges.len() < MAX_RULE_OFFENDING_EDGES {
                offending_edges.push(edge.offending());
            }
        }
    }
    finish_evaluation(
        index,
        name,
        rule,
        unit,
        edges.len(),
        offending_total,
        offending_edges,
        offending_units.into_iter().collect(),
        Vec::new(),
        graph_truncated,
    )
}

fn evaluate_no_cycles(
    index: usize,
    rule: &RuleSpec,
    unit: &str,
    edges: &[UnitEdge],
    graph_truncated: bool,
) -> RuleEvaluation {
    let name = rule_name(rule, index);
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in edges {
        if edge.from_unit == edge.to_unit {
            continue;
        }
        nodes.insert(edge.from_unit.clone());
        nodes.insert(edge.to_unit.clone());
        adjacency
            .entry(edge.from_unit.clone())
            .or_default()
            .push(edge.to_unit.clone());
    }
    for targets in adjacency.values_mut() {
        targets.sort();
        targets.dedup();
    }
    let mut index_counter = 0usize;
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
                &mut index_counter,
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
    cycles.dedup();
    let cycle_total = cycles.len();
    if cycles.len() > MAX_RULE_CYCLES {
        cycles.truncate(MAX_RULE_CYCLES);
    }
    let cycle_nodes: BTreeSet<&str> = cycles
        .iter()
        .flat_map(|cycle| cycle.iter().map(String::as_str))
        .collect();
    let mut offending_edges = Vec::new();
    let mut offending_total = 0u64;
    let mut seen_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in edges {
        if edge.from_unit == edge.to_unit {
            continue;
        }
        if cycle_nodes.contains(edge.from_unit.as_str())
            && cycle_nodes.contains(edge.to_unit.as_str())
            && seen_edges.insert((edge.from_unit.clone(), edge.to_unit.clone()))
        {
            offending_total += 1;
            if offending_edges.len() < MAX_RULE_OFFENDING_EDGES {
                offending_edges.push(edge.offending());
            }
        }
    }
    let mut evaluation = finish_evaluation(
        index,
        name,
        rule,
        unit,
        edges.len(),
        offending_total,
        offending_edges,
        Vec::new(),
        cycles,
        graph_truncated,
    );
    if cycle_total > MAX_RULE_CYCLES {
        evaluation.truncated = true;
    }
    evaluation
}

fn evaluate_max_fan_out(
    index: usize,
    rule: &RuleSpec,
    unit: &str,
    edges: &[UnitEdge],
    graph_truncated: bool,
) -> RuleEvaluation {
    let name = rule_name(rule, index);
    let Some(max) = rule.max else {
        return not_computed(index, name, rule, unit.to_owned(), "invalid_rule");
    };
    let mut outbound: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in edges {
        if edge.from_unit == edge.to_unit {
            continue;
        }
        outbound
            .entry(edge.from_unit.clone())
            .or_default()
            .insert(edge.to_unit.clone());
    }
    let violating: BTreeSet<String> = outbound
        .iter()
        .filter(|(_, targets)| u64::try_from(targets.len()).unwrap_or(u64::MAX) > u64::from(max))
        .map(|(from, _)| from.clone())
        .collect();
    let mut offending_edges = Vec::new();
    let mut offending_total = 0u64;
    for edge in edges {
        if edge.from_unit == edge.to_unit || !violating.contains(&edge.from_unit) {
            continue;
        }
        offending_total += 1;
        if offending_edges.len() < MAX_RULE_OFFENDING_EDGES {
            offending_edges.push(edge.offending());
        }
    }
    finish_evaluation(
        index,
        name,
        rule,
        unit,
        edges.len(),
        offending_total,
        offending_edges,
        violating.into_iter().collect(),
        Vec::new(),
        graph_truncated,
    )
}

#[allow(clippy::too_many_arguments)] // reason: one shared finalizer fills every evaluation field.
fn finish_evaluation(
    index: usize,
    name: String,
    rule: &RuleSpec,
    unit: &str,
    checked_edges: usize,
    offending_total: u64,
    offending_edges: Vec<RuleOffendingEdge>,
    violating_units: Vec<String>,
    cycles: Vec<Vec<String>>,
    graph_truncated: bool,
) -> RuleEvaluation {
    let listed = u64::try_from(offending_edges.len()).unwrap_or(u64::MAX);
    let (status, reason) = if offending_total > 0 {
        ("fail".to_owned(), None)
    } else if graph_truncated {
        (
            "not_computed".to_owned(),
            Some("graph_truncated".to_owned()),
        )
    } else {
        ("pass".to_owned(), None)
    };
    RuleEvaluation {
        index,
        name,
        kind: rule.kind.clone(),
        status,
        reason,
        unit: unit.to_owned(),
        checked_edges: u64::try_from(checked_edges).unwrap_or(u64::MAX),
        offending_total,
        truncated: offending_total > listed,
        offending_edges,
        violating_units,
        cycles,
    }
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

#[allow(clippy::too_many_arguments)] // reason: Tarjan's state is clearer as explicit arrays.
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
            let is_root = top == node;
            component.push(top);
            if is_root {
                break;
            }
        }
        components.push(component);
    }
}

/// Load architecture rules from `.coding/architecture.json` if it exists.
///
/// The legacy boundary-rule object `{name, from, forbid}` is accepted as a `no_import` rule;
/// an object with `kind` is parsed as a full [`RuleSpec`].
///
/// # Errors
///
/// A message when the config file is not valid JSON or contains a malformed rule.
pub fn config_rules(files: &BTreeMap<&str, &str>) -> Result<Vec<RuleSpec>, String> {
    let Some(raw) = files.get(".coding/architecture.json") else {
        return Ok(Vec::new());
    };
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|error| format!("invalid architecture config: {error}"))?;
    let Some(rules) = value.get("rules").and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        if rule.get("kind").is_some() {
            let spec: RuleSpec = serde_json::from_value(rule.clone())
                .map_err(|error| format!("rule #{index} is invalid: {error}"))?;
            out.push(spec);
        } else {
            let from = string_or_list(rule.get("from"));
            let forbid = string_or_list(rule.get("forbid"));
            if from.is_empty() || forbid.is_empty() {
                return Err(format!("legacy rule #{index} needs from and forbid globs"));
            }
            out.push(RuleSpec {
                name: rule
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                kind: "no_import".to_owned(),
                from,
                forbid,
                layers: Vec::new(),
                max: None,
                unit: None,
            });
        }
    }
    Ok(out)
}

fn string_or_list(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::String(text)) => vec![text.clone()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Evaluate rules supplied by the request, or the workspace config rules when `rules` is empty.
///
/// # Errors
///
/// A message when the scope globs are invalid or the workspace config is malformed.
pub fn architecture_rules_document(
    tree: &Tree,
    scope: &Scope,
    rules: &[RuleSpec],
) -> Result<RulesReport, String> {
    let selected = scope.select(tree)?;
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let graph_doc = graph::build(tree, &files);
    if rules.is_empty() {
        match config_rules(&files) {
            Ok(config) => Ok(evaluate(&graph_doc, &config)),
            Err(error) => {
                let mut report = evaluate(&graph_doc, &[]);
                report.config_error = Some(truncate(&error, 500));
                report.digest.clear();
                if let Ok(digest) = digest_value(&report) {
                    report.digest = digest;
                }
                Ok(report)
            }
        }
    } else {
        Ok(evaluate(&graph_doc, rules))
    }
}

/// Evaluate only the workspace's `.coding/architecture.json` rules (used by the architecture
/// bundle). A malformed config is reported in `config_error`, never ignored silently.
#[must_use]
pub fn evaluate_config(graph: &Graph, files: &BTreeMap<&str, &str>) -> RulesReport {
    match config_rules(files) {
        Ok(rules) => evaluate(graph, &rules),
        Err(error) => {
            let mut report = evaluate(graph, &[]);
            report.config_error = Some(truncate(&error, 500));
            report.digest.clear();
            if let Ok(digest) = digest_value(&report) {
                report.digest = digest;
            }
            report
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    fn fixture_graph() -> (Tree, Graph) {
        let tree = tree_of(&[
            ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
            ("a/src/lib.rs", "use b::b;\npub fn alpha() { b(); }\n"),
            ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
            (
                "b/src/lib.rs",
                "use a::alpha;\npub struct B;\npub fn b() { alpha(); }\n",
            ),
            ("c/Cargo.toml", "[package]\nname = \"c\"\n"),
            (
                "c/src/lib.rs",
                "use a::alpha;\nuse b::b;\npub fn c() { alpha(); b(); }\n",
            ),
        ]);
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        (tree, graph)
    }

    fn rule(kind: &str) -> RuleSpec {
        RuleSpec {
            name: None,
            kind: kind.to_owned(),
            from: Vec::new(),
            forbid: Vec::new(),
            layers: Vec::new(),
            max: None,
            unit: None,
        }
    }

    #[test]
    fn no_import_flags_offending_edges_and_passes_clean_rules() {
        let (_tree, graph) = fixture_graph();
        let mut forbid = rule("no_import");
        forbid.from = vec!["b".to_owned()];
        forbid.forbid = vec!["a".to_owned()];
        let mut clean = rule("no_import");
        clean.from = vec!["c".to_owned()];
        clean.forbid = vec!["b".to_owned()];
        let report = evaluate(&graph, &[forbid, clean]);
        assert_eq!(report.rules[0].status, "fail");
        assert_eq!(report.rules[0].offending_total, 1);
        assert_eq!(report.rules[0].offending_edges[0].from, "module:b");
        assert_eq!(report.rules[0].offending_edges[0].to, "module:a");
        assert_eq!(report.rules[1].status, "fail"); // c imports b
        let mut pass = rule("no_import");
        pass.from = vec!["a".to_owned()];
        pass.forbid = vec!["c".to_owned()];
        let report = evaluate(&graph, &[pass]);
        assert_eq!(report.rules[0].status, "pass");
        assert_eq!(report.passed, 1);
    }

    #[test]
    fn layers_flags_upward_imports() {
        let (_tree, graph) = fixture_graph();
        // c may depend on a and b; a and b share a layer and import each other (allowed).
        let mut passing = rule("layers");
        passing.layers = vec![
            LayerSpec {
                name: "top".to_owned(),
                patterns: vec!["c".to_owned()],
            },
            LayerSpec {
                name: "core".to_owned(),
                patterns: vec!["a".to_owned(), "b".to_owned()],
            },
        ];
        let report = evaluate(&graph, &[passing]);
        assert_eq!(report.rules[0].status, "pass", "{:?}", report.rules[0]);

        // With a above b, a -> b is an upward import and must be flagged.
        let mut upward = rule("layers");
        upward.layers = vec![
            LayerSpec {
                name: "top".to_owned(),
                patterns: vec!["a".to_owned()],
            },
            LayerSpec {
                name: "base".to_owned(),
                patterns: vec!["b".to_owned()],
            },
        ];
        let report = evaluate(&graph, &[upward]);
        assert_eq!(report.rules[0].status, "fail");
        assert_eq!(report.rules[0].offending_edges[0].from, "module:b");
        assert_eq!(report.rules[0].offending_edges[0].to, "module:a");
    }

    #[test]
    fn no_cycles_reports_component_and_offending_edges() {
        let (_tree, graph) = fixture_graph();
        let report = evaluate(&graph, &[rule("no_cycles")]);
        let cycles = &report.rules[0].cycles;
        assert!(
            cycles
                .iter()
                .any(|cycle| cycle.contains(&"module:a".to_owned())
                    && cycle.contains(&"module:b".to_owned())),
            "{cycles:?}"
        );
        assert_eq!(report.rules[0].status, "fail");
        assert!(report.rules[0].offending_total >= 2);
    }

    #[test]
    fn max_fan_out_flags_units_over_threshold() {
        let (_tree, graph) = fixture_graph();
        let mut rule_spec = rule("max_fan_out");
        rule_spec.max = Some(1);
        let report = evaluate(&graph, &[rule_spec]);
        assert_eq!(report.rules[0].status, "fail");
        // c imports two modules (a and b).
        assert!(
            report.rules[0]
                .violating_units
                .contains(&"module:c".to_owned())
        );
        let mut zero = rule("max_fan_out");
        zero.max = Some(100);
        let report = evaluate(&graph, &[zero]);
        assert_eq!(report.rules[0].status, "pass");
    }

    #[test]
    fn invalid_rules_are_not_computed_never_pass() {
        let (_tree, graph) = fixture_graph();
        let empty = rule("no_import");
        let unknown = rule("mystery");
        let mut no_max = rule("max_fan_out");
        no_max.max = None;
        let report = evaluate(&graph, &[empty, unknown, no_max]);
        for evaluation in &report.rules {
            assert_eq!(evaluation.status, "not_computed", "{evaluation:?}");
            assert!(evaluation.reason.is_some());
        }
        assert_eq!(report.not_computed, 3);
        assert_eq!(report.failed, 0);
    }

    #[test]
    fn legacy_config_maps_to_no_import() {
        let (_tree, graph) = fixture_graph();
        let mut files: BTreeMap<&str, &str> = BTreeMap::new();
        files.insert(
            ".coding/architecture.json",
            r#"{"rules":[{"name":"no-b-to-a","from":"b","forbid":["a"]}]}"#,
        );
        let report = evaluate_config(&graph, &files);
        assert_eq!(report.config_error, None);
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].name, "no-b-to-a");
        assert_eq!(report.rules[0].status, "fail");
    }

    #[test]
    fn malformed_config_reports_error_not_pass() {
        let (_tree, graph) = fixture_graph();
        let mut files: BTreeMap<&str, &str> = BTreeMap::new();
        files.insert(".coding/architecture.json", "{not json");
        let report = evaluate_config(&graph, &files);
        assert!(report.config_error.is_some());
        assert_eq!(report.rules.len(), 0);
    }
}
