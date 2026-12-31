//! Gherkin scenario extraction and traceability from caller-supplied artifact anchors (`ArchiMate`,
//! `BPMN`, `UML`, `BDD`) to code anchors, plus computed conformance gaps.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    EdgeKind, Graph, MAX_SCENARIO_STEPS, NodeKind, TRACEABILITY_SCHEMA, collapse, digest_value,
    gherkin, normalize_id,
};

/// The most matches one anchor resolution lists.
const MAX_ANCHOR_MATCHES: usize = 200;
/// The most gaps one report lists per kind.
const MAX_GAPS_PER_KIND: usize = 100;
/// The most unmatched routes/components one report lists.
const MAX_UNMAPPED: usize = 200;

/// One parsed Gherkin scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    pub feature: String,
    pub name: String,
    pub verify: Option<String>,
    pub tags: Vec<String>,
    pub steps: Vec<String>,
    pub path: String,
    pub line: u32,
}

/// One parsed Gherkin feature document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureDoc {
    pub name: String,
    pub path: String,
    pub scenarios: Vec<Scenario>,
}

/// Parse every `.feature` file in `selected`.
#[must_use]
pub fn parse_features(selected: &BTreeMap<&str, &str>) -> Vec<FeatureDoc> {
    let mut docs = Vec::new();
    for (path, text) in selected {
        if !path.ends_with(".feature") {
            continue;
        }
        docs.push(parse_feature(path, text));
    }
    docs
}

/// Parse one Gherkin feature document (bounded; tags, scenarios and steps).
#[must_use]
pub fn parse_feature(path: &str, text: &str) -> FeatureDoc {
    let documents = gherkin::documents(path, text);
    let name = documents
        .last()
        .map_or_else(String::new, |document| collapse(&document.name));
    let scenarios = documents
        .iter()
        .flat_map(|document| {
            let feature = collapse(&document.name);
            document
                .scenarios
                .iter()
                .map(move |scenario| scenario_of(&feature, path, scenario))
        })
        .collect();
    FeatureDoc {
        name,
        path: path.to_owned(),
        scenarios,
    }
}

fn scenario_of(feature: &str, path: &str, scenario: &gherkin::FeatureScenario) -> Scenario {
    let mut tags: Vec<String> = scenario.tags.iter().map(|tag| collapse(tag)).collect();
    tags.sort();
    tags.dedup();
    let verify = tags.iter().find_map(|tag| {
        tag.strip_prefix("@verify=")
            .map(collapse)
            .filter(|value| !value.is_empty())
    });
    Scenario {
        feature: feature.to_owned(),
        name: collapse(&scenario.name),
        verify,
        tags,
        steps: scenario
            .steps
            .iter()
            .take(MAX_SCENARIO_STEPS)
            .map(|step| collapse(&step.text))
            .collect(),
        path: path.to_owned(),
        line: scenario.line,
    }
}

/// One caller-supplied high-level artifact anchor and its repo selectors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnchorInput {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify: Vec<String>,
}

/// The resolution status of one anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorStatus {
    Matched,
    Missing,
    Ambiguous,
}

/// One code anchor a selector resolved to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorMatch {
    pub node_id: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// The resolved code anchors of one high-level artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorResolution {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub status: AnchorStatus,
    pub matches: Vec<AnchorMatch>,
}

/// A computed conformance gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub kind: String,
    pub id: String,
    pub detail: String,
}

/// Code components and routes no anchor mapped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmappedCode {
    pub components: Vec<String>,
    pub routes: Vec<String>,
}

/// One scenario with its resolved tests and symbols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioView {
    pub id: String,
    pub name: String,
    pub feature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    pub path: String,
    pub line: u32,
    pub tags: Vec<String>,
    pub steps: Vec<String>,
    pub tests: Vec<String>,
    pub symbols: Vec<String>,
    pub status: String,
}

/// Summary counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceCounts {
    pub scenarios: usize,
    pub scenarios_without_test: usize,
    pub anchors_matched: usize,
    pub anchors_missing: usize,
    pub anchors_ambiguous: usize,
    pub gaps: usize,
    pub unmapped_components: usize,
    pub unmapped_routes: usize,
}

/// The traceability report document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceabilityReport {
    pub schema: String,
    pub scenarios: Vec<ScenarioView>,
    pub anchors: Vec<AnchorResolution>,
    pub gaps: Vec<Gap>,
    pub unmapped: UnmappedCode,
    pub counts: TraceCounts,
    pub digest: String,
}

/// Compute traceability and anchor resolution for `graph`, given caller anchors and the
/// selected files (for `openapi.json` conformance).
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one report builder over scenarios, anchors and gaps.
pub fn trace(
    graph: &Graph,
    anchors: &[AnchorInput],
    files: &BTreeMap<&str, &str>,
) -> TraceabilityReport {
    let mut gaps: Vec<Gap> = Vec::new();
    let mut gap_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut push_gap = |kind: &'static str, id: String, detail: String, gaps: &mut Vec<Gap>| {
        let count = gap_counts.entry(kind).or_insert(0);
        if *count < MAX_GAPS_PER_KIND {
            gaps.push(Gap {
                kind: kind.to_owned(),
                id,
                detail,
            });
            *count += 1;
        }
    };

    // Scenario views with their linked tests and the tests' called symbols.
    // A test beside the code it tests can be a plain symbol node.
    let verified: BTreeSet<&str> = graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::Verifies)
        .map(|edge| edge.to.as_str())
        .collect();
    let tests_by_id: BTreeMap<&str, &super::GraphNode> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Test || verified.contains(node.id.as_str()))
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut scenario_views: Vec<ScenarioView> = Vec::new();
    let mut scenarios_with_test: BTreeSet<String> = BTreeSet::new();
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Scenario)
    {
        let mut tests: Vec<String> = graph
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Verifies && edge.from == node.id)
            .map(|edge| edge.to.clone())
            .collect();
        tests.sort();
        tests.dedup();
        let mut symbols: BTreeSet<String> = BTreeSet::new();
        for test in &tests {
            if let Some(test_node) = tests_by_id.get(test.as_str()) {
                symbols.insert(format!(
                    "{}::{}",
                    test_node.path.as_deref().unwrap_or(""),
                    test_node.name
                ));
            }
            for edge in graph
                .edges
                .iter()
                .filter(|edge| edge.from.as_str() == test.as_str())
            {
                if edge.kind == EdgeKind::Calls && edge.confidence != super::Confidence::Candidate {
                    symbols.insert(edge.to.clone());
                }
            }
        }
        if tests.is_empty() {
            push_gap(
                "scenario_without_test",
                node.id.clone(),
                format!(
                    "scenario {:?} has no test referencing its @verify id",
                    node.name
                ),
                &mut gaps,
            );
        } else {
            scenarios_with_test.insert(node.id.clone());
        }
        let tags = node
            .attrs
            .get("tags")
            .map_or_else(Vec::new, |raw| raw.split(',').map(str::to_owned).collect());
        scenario_views.push(ScenarioView {
            id: node.id.clone(),
            name: node.name.clone(),
            feature: node.attrs.get("feature").cloned().unwrap_or_default(),
            verify: node.attrs.get("verify").cloned(),
            path: node.path.clone().unwrap_or_default(),
            line: node.start_line.unwrap_or(0),
            tags,
            steps: Vec::new(),
            tests,
            symbols: symbols.into_iter().collect(),
            status: String::new(),
        });
    }
    // Fill scenario steps from the parsed feature files (bounded).
    let features = parse_features(files);
    let mut steps_by_key: BTreeMap<(String, u32), Vec<String>> = BTreeMap::new();
    for feature in &features {
        for scenario in &feature.scenarios {
            steps_by_key.insert(
                (scenario.path.clone(), scenario.line),
                scenario.steps.clone(),
            );
        }
    }
    for view in &mut scenario_views {
        if let Some(steps) = steps_by_key.get(&(view.path.clone(), view.line)) {
            view.steps.clone_from(steps);
        }
        view.status = if view.tests.is_empty() {
            "unmapped".to_owned()
        } else {
            "mapped".to_owned()
        };
    }
    scenario_views.sort_by(|a, b| a.id.cmp(&b.id));

    // Test nodes with no scenario verifying them (only test files/named tests; bounded gaps).
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Test)
    {
        if !verified.contains(node.id.as_str()) {
            push_gap(
                "test_without_scenario",
                node.id.clone(),
                format!(
                    "test {} ({}) is not referenced by any @verify scenario",
                    node.qualified.as_deref().unwrap_or(&node.name),
                    node.path.as_deref().unwrap_or("")
                ),
                &mut gaps,
            );
        }
    }

    // Anchor resolution.
    let mut anchors_out: Vec<AnchorResolution> = Vec::new();
    let mut mapped_modules: BTreeSet<String> = BTreeSet::new();
    let mut mapped_routes: BTreeSet<String> = BTreeSet::new();
    for anchor in anchors {
        let mut matches: Vec<AnchorMatch> = Vec::new();
        let mut ambiguous = false;
        for selector in &anchor.paths {
            let prefix = selector.trim_matches('/');
            let mut hit_count = 0usize;
            for node in graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::File)
            {
                if let Some(path) = &node.path
                    && (prefix.is_empty()
                        || path == prefix
                        || path.starts_with(&format!("{prefix}/")))
                {
                    matches.push(AnchorMatch {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_owned(),
                        name: node.name.clone(),
                        path: node.path.clone(),
                        line: None,
                    });
                    hit_count += 1;
                    if hit_count >= MAX_ANCHOR_MATCHES {
                        break;
                    }
                }
            }
            if hit_count > 0 {
                for node in graph
                    .nodes
                    .iter()
                    .filter(|node| node.kind == NodeKind::Module)
                {
                    let module_path = node.path.as_deref().unwrap_or("");
                    if prefix.is_empty()
                        || module_path == prefix
                        || module_path.starts_with(&format!("{prefix}/"))
                    {
                        mapped_modules.insert(node.id.clone());
                    }
                }
            }
        }
        for selector in &anchor.symbols {
            let found = find_nodes(graph, selector, &[NodeKind::Symbol, NodeKind::Test]);
            if found.len() > 1 {
                ambiguous = true;
            }
            for node in found.into_iter().take(MAX_ANCHOR_MATCHES) {
                matches.push(match_of(node));
            }
        }
        for selector in &anchor.routes {
            let trimmed = selector.trim();
            let (method, route) = trimmed
                .split_once(' ')
                .filter(|(first, _)| first.chars().all(|c| c.is_ascii_alphabetic()))
                .map_or((None, trimmed), |(method, route)| {
                    (Some(method.to_ascii_uppercase()), route.trim())
                });
            let mut hit_count = 0usize;
            for node in graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Route)
            {
                let node_route = node.attrs.get("route").map_or("", String::as_str);
                let node_method = node.attrs.get("method").map_or("", String::as_str);
                let route_ok = node_route == route || node.id == trimmed;
                let method_ok = method.as_deref().is_none_or(|m| m == node_method);
                if route_ok && method_ok {
                    matches.push(match_of(node));
                    mapped_routes.insert(node.id.clone());
                    hit_count += 1;
                }
            }
            if hit_count > 1 && method.is_none() {
                ambiguous = true;
            }
        }
        for selector in &anchor.tests {
            let needle = selector.to_ascii_lowercase();
            let found: Vec<&super::GraphNode> = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::Test
                        && (node.name.to_ascii_lowercase().contains(&needle)
                            || node
                                .qualified
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&needle)
                            || node.id == *selector)
                })
                .collect();
            if found.len() > 1 {
                ambiguous = true;
            }
            for node in found.into_iter().take(MAX_ANCHOR_MATCHES) {
                matches.push(match_of(node));
            }
        }
        for selector in &anchor.verify {
            let wanted = normalize_id(selector);
            let mut hit_count = 0usize;
            for node in graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Scenario)
            {
                let verify = node.attrs.get("verify").map_or("", String::as_str);
                if !verify.is_empty()
                    && (normalize_id(verify) == wanted || verify == selector.as_str())
                {
                    matches.push(match_of(node));
                    hit_count += 1;
                    for edge in graph
                        .edges
                        .iter()
                        .filter(|edge| edge.kind == EdgeKind::Verifies && edge.from == node.id)
                    {
                        if let Some(test) = tests_by_id.get(edge.to.as_str()) {
                            matches.push(match_of(test));
                        }
                    }
                }
            }
            if hit_count == 0 {
                // A bare verify id may also name a test even when the feature file is absent.
                for node in graph
                    .nodes
                    .iter()
                    .filter(|node| node.kind == NodeKind::Test)
                {
                    let haystack = normalize_id(&format!(
                        "{} {}",
                        node.name,
                        node.path.as_deref().unwrap_or("")
                    ));
                    if !wanted.is_empty() && haystack.contains(&wanted) {
                        matches.push(match_of(node));
                    }
                }
            }
        }
        matches.sort_by(|a, b| (&a.node_id, a.kind.as_str()).cmp(&(&b.node_id, b.kind.as_str())));
        matches.dedup_by(|a, b| a.node_id == b.node_id);
        matches.truncate(MAX_ANCHOR_MATCHES);
        let status = if matches.is_empty() {
            AnchorStatus::Missing
        } else if ambiguous {
            AnchorStatus::Ambiguous
        } else {
            AnchorStatus::Matched
        };
        if status == AnchorStatus::Missing {
            push_gap(
                "anchor_missing",
                anchor.id.clone(),
                format!("anchor {:?} matched no code node", anchor.id),
                &mut gaps,
            );
        }
        anchors_out.push(AnchorResolution {
            id: anchor.id.clone(),
            kind: anchor.kind.clone(),
            status,
            matches,
        });
    }
    anchors_out.sort_by(|a, b| a.id.cmp(&b.id));

    // Unmapped code: modules not touched by any anchor path, routes not named by any anchor.
    let mut unmapped = UnmappedCode::default();
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Module)
    {
        if !mapped_modules.contains(&node.id) && unmapped.components.len() < MAX_UNMAPPED {
            unmapped.components.push(node.id.clone());
        }
    }
    for node in graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Route)
    {
        if !mapped_routes.contains(&node.id) && unmapped.routes.len() < MAX_UNMAPPED {
            unmapped.routes.push(node.id.clone());
        }
    }

    // OpenAPI conformance: routes in code vs operations declared in workspace `openapi.json`.
    if let Some(raw) = files.get("openapi.json")
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(paths) = doc.get("paths").and_then(serde_json::Value::as_object)
    {
        let mut spec_ops: BTreeSet<(String, String)> = BTreeSet::new();
        for (path, item) in paths {
            if let Some(methods) = item.as_object() {
                for method in methods.keys() {
                    let upper = method.to_ascii_uppercase();
                    if ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
                        .contains(&upper.as_str())
                    {
                        spec_ops.insert((upper, path.clone()));
                    }
                }
            }
        }
        let mut code_ops: BTreeSet<(String, String)> = BTreeSet::new();
        for node in graph
            .nodes
            .iter()
            .filter(|node| node.kind == NodeKind::Route)
        {
            let method = node.attrs.get("method").cloned().unwrap_or_default();
            let route = node.attrs.get("route").cloned().unwrap_or_default();
            code_ops.insert((method, route));
        }
        for (method, route) in &code_ops {
            if !spec_ops.contains(&(method.clone(), route.clone())) {
                push_gap(
                    "route_not_in_openapi",
                    format!("{method} {route}"),
                    "a route in the code is absent from openapi.json".to_owned(),
                    &mut gaps,
                );
            }
        }
        for (method, route) in &spec_ops {
            if !code_ops.contains(&(method.clone(), route.clone())) {
                push_gap(
                    "openapi_operation_without_route",
                    format!("{method} {route}"),
                    "openapi.json declares an operation no route in the code implements".to_owned(),
                    &mut gaps,
                );
            }
        }
    }

    let counts = TraceCounts {
        scenarios: scenario_views.len(),
        scenarios_without_test: scenario_views
            .iter()
            .filter(|view| view.tests.is_empty())
            .count(),
        anchors_matched: anchors_out
            .iter()
            .filter(|anchor| anchor.status == AnchorStatus::Matched)
            .count(),
        anchors_missing: anchors_out
            .iter()
            .filter(|anchor| anchor.status == AnchorStatus::Missing)
            .count(),
        anchors_ambiguous: anchors_out
            .iter()
            .filter(|anchor| anchor.status == AnchorStatus::Ambiguous)
            .count(),
        gaps: gaps.len(),
        unmapped_components: unmapped.components.len(),
        unmapped_routes: unmapped.routes.len(),
    };
    let mut report = TraceabilityReport {
        schema: TRACEABILITY_SCHEMA.to_owned(),
        scenarios: scenario_views,
        anchors: anchors_out,
        gaps,
        unmapped,
        counts,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn match_of(node: &super::GraphNode) -> AnchorMatch {
    AnchorMatch {
        node_id: node.id.clone(),
        kind: node.kind.as_str().to_owned(),
        name: node.qualified.clone().unwrap_or_else(|| node.name.clone()),
        path: node.path.clone(),
        line: node.start_line,
    }
}

fn find_nodes<'a>(
    graph: &'a Graph,
    selector: &str,
    kinds: &[NodeKind],
) -> Vec<&'a super::GraphNode> {
    graph
        .nodes
        .iter()
        .filter(|node| {
            if !kinds.contains(&node.kind) {
                return false;
            }
            let qualified = node.qualified.as_deref().unwrap_or("");
            node.id == selector
                || node.name == selector
                || qualified == selector
                || qualified.ends_with(&format!(".{selector}"))
                || qualified.ends_with(&format!("::{selector}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    #[test]
    fn parses_tags_scenarios_and_steps() {
        let doc = parse_feature(
            "specs/a.feature",
            "Feature: demo\n  @verify=CI1.1\n  Scenario: works\n    Given a tree\n    When graph runs\n    Then nodes exist\n",
        );
        assert_eq!(doc.name, "demo");
        assert_eq!(doc.scenarios.len(), 1);
        assert_eq!(doc.scenarios[0].verify.as_deref(), Some("CI1.1"));
        assert_eq!(doc.scenarios[0].steps.len(), 3);
    }

    #[test]
    fn scenarios_keep_their_document_form() {
        let doc = parse_feature(
            "specs/b.feature",
            "@web @area\nFeature:  The   shop\n  Background:\n    Given a shop\n\n  # a note\n  @verify=B.2 @area\n  Scenario Outline: buy   <n>\n    Given  <n>   items\n    * paid\n    Examples:\n      | n |\n      | 1 |\n\n  Scenario: leave\n    But nothing\n",
        );
        assert_eq!(doc.name, "The shop");
        assert_eq!(doc.path, "specs/b.feature");
        let expected =
            |name: &str, verify: Option<&str>, tags: &[&str], steps: &[&str], line| Scenario {
                feature: "The shop".to_owned(),
                name: name.to_owned(),
                verify: verify.map(str::to_owned),
                tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
                steps: steps.iter().map(|step| (*step).to_owned()).collect(),
                path: "specs/b.feature".to_owned(),
                line,
            };
        assert_eq!(
            doc.scenarios,
            [
                expected(
                    "buy <n>",
                    Some("B.2"),
                    &["@area", "@verify=B.2", "@web"],
                    &["<n> items", "paid"],
                    8
                ),
                expected("leave", None, &["@area", "@web"], &["nothing"], 15),
            ]
        );

        let two = parse_feature(
            "c.feature",
            "Scenario: loose\n  Given a\n@x\nFeature: one\nScenario: b\nFeature: two\nScenario: c\n",
        );
        assert_eq!(two.name, "two");
        let read: Vec<(&str, &str, usize)> = two
            .scenarios
            .iter()
            .map(|s| (s.feature.as_str(), s.name.as_str(), s.tags.len()))
            .collect();
        assert_eq!(read, [("", "loose", 0), ("one", "b", 1), ("two", "c", 0)]);
    }

    #[test]
    fn a_plain_feature_keeps_its_full_trace() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "specs/pay.feature",
                "@web\nFeature: Payments\n\n  @verify=PAY.1\n  Scenario: Pay an invoice\n    Given an invoice\n    When I pay\n    Then it is settled\n    And I get a receipt\n\n  Scenario: Refund a payment\n    Given a payment\n    Then it is refunded\n",
            ),
            ("tests/test_pay.py", "def test_pay1():\n    pass\n"),
        ];
        let tree = tree_of(&files);
        let selected = files.into_iter().collect::<BTreeMap<_, _>>();
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let report = serde_json::to_value(trace(&graph, &[], &selected)).expect("report");
        assert_eq!(
            report["scenarios"],
            serde_json::json!([
                {
                    "id": "scenario:specs/pay.feature#PAY.1:5",
                    "name": "Pay an invoice",
                    "feature": "Payments",
                    "verify": "PAY.1",
                    "path": "specs/pay.feature",
                    "line": 5,
                    "tags": ["@verify=PAY.1", "@web"],
                    "steps": ["an invoice", "I pay", "it is settled", "I get a receipt"],
                    "tests": ["test:tests/test_pay.py#test_pay1:function"],
                    "symbols": ["tests/test_pay.py::test_pay1"],
                    "status": "mapped",
                },
                {
                    "id": "scenario:specs/pay.feature#refundapayment:11",
                    "name": "Refund a payment",
                    "feature": "Payments",
                    "path": "specs/pay.feature",
                    "line": 11,
                    "tags": ["@web"],
                    "steps": ["a payment", "it is refunded"],
                    "tests": [],
                    "symbols": [],
                    "status": "unmapped",
                },
            ])
        );
        assert_eq!(
            report["gaps"],
            serde_json::json!([{
                "kind": "scenario_without_test",
                "id": "scenario:specs/pay.feature#refundapayment:11",
                "detail": "scenario \"Refund a payment\" has no test referencing its @verify id",
            }])
        );
    }

    #[test]
    fn traceability_resolves_scenarios_anchors_and_gaps() {
        let files: Vec<(&'static str, &'static str)> = vec![
            ("src/lib.rs", "pub fn helper() {}\npub fn route() {}\n"),
            ("tests/test_demo.rs", "fn test_ci11() { helper(); }\n"),
            (
                "specs/demo.feature",
                "Feature: demo\n  @verify=CI1.1\n  Scenario: works\n    Given a\n    Then b\n",
            ),
            (
                "specs/missing.feature",
                "Feature: missing\n  @verify=NO.9\n  Scenario: untested\n    Given a\n    Then b\n",
            ),
            ("openapi.json", "{\"paths\":{\"/api/x\":{\"get\":{}}}}"),
            (
                "src/routes.rs",
                "pub fn setup() { axum::Router::new().route(\"/api/x\", get(route)); }\n",
            ),
        ];
        let tree = tree_of(&files);
        let selected = files.into_iter().collect::<BTreeMap<_, _>>();
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let anchors = vec![
            AnchorInput {
                id: "archimate:billing".to_owned(),
                kind: Some("archimate".to_owned()),
                paths: vec!["src".to_owned()],
                ..AnchorInput::default()
            },
            AnchorInput {
                id: "bpmn:step-1".to_owned(),
                kind: Some("bpmn".to_owned()),
                verify: vec!["CI1.1".to_owned()],
                ..AnchorInput::default()
            },
            AnchorInput {
                id: "uml:missing".to_owned(),
                kind: Some("uml".to_owned()),
                symbols: vec!["does_not_exist".to_owned()],
                ..AnchorInput::default()
            },
        ];
        let report = trace(&graph, &anchors, &selected);
        assert_eq!(report.schema, "coding.traceability/1");
        assert_eq!(report.scenarios.len(), 2);
        assert_eq!(report.counts.scenarios_without_test, 1);
        let by_id: BTreeMap<&str, &AnchorResolution> = report
            .anchors
            .iter()
            .map(|anchor| (anchor.id.as_str(), anchor))
            .collect();
        assert_eq!(by_id["archimate:billing"].status, AnchorStatus::Matched);
        assert_eq!(by_id["bpmn:step-1"].status, AnchorStatus::Matched);
        assert_eq!(by_id["uml:missing"].status, AnchorStatus::Missing);
        assert!(
            report
                .gaps
                .iter()
                .any(|gap| gap.kind == "scenario_without_test")
        );
        assert!(report.gaps.iter().any(|gap| gap.kind == "anchor_missing"));
        assert_ne!(report.digest, "");
    }
}
