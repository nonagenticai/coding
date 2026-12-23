//! Deterministic semantic-redundancy candidate analysis (`coding.redundancy/1`).
//!
//! This complements the token-based duplication engine: two symbols can be structurally similar
//! (same behaviour shape — callees, imported files, routes, data entities and linked
//! tests/scenarios) while their tokens differ. Everything here is **pure** over the existing
//! [`super::Graph`] built from a workspace [`Tree`]: no LLM, no network, no process execution.
//!
//! A candidate is structural evidence, **not** proof of semantic equivalence. A human or agent
//! must adjudicate every pair before treating it as duplicate, dead or mergeable code.
//!
//! Fixed thresholds (echoed in [`RedundancyLimits`] on every document):
//! - structural symbol pairs (same ecosystem): at least 3 shared signature features and
//!   containment of at least 60% (`6000` basis points);
//! - component pairs: at least 2 shared dependency/route features and containment >= 60%;
//! - scenario pairs: at least 2 shared normalized step shingles (bigrams) and containment >= 60%.
//!
//! Pair comparisons are partitioned into fixed per-phase shares of [`MAX_PAIR_COMPARISONS`]:
//! structural symbols get 50%, components 25% and scenarios 25% (echoed as
//! `max_structural_pair_comparisons`, `max_component_pair_comparisons` and
//! `max_scenario_pair_comparisons` in [`RedundancyLimits`]), so one dense phase cannot starve
//! the others. Structural pair scans round-robin across ecosystems so one language cannot
//! exhaust the structural share before the others are compared.
//!
//! Containment is `|intersection| / min(|left|, |right|)` in basis points `0..=10000`; a smaller
//! signature fully contained in a larger one scores `10000`. Jaccard is not a gate and is only
//! noted in each candidate's `reason` for orientation.
//!
//! Structural candidates fill the per-kind cap round-robin across ecosystems (each ecosystem's
//! signatures are ordered by path, line and node id), and `candidates_by_language` reports
//! per-language `candidates_available`, `candidates_considered` and `truncated` counts so one
//! language cannot fill the cap alone and omissions are visible.
//!
//! Symbol signatures are derived from graph data only: callee target ids (`calls` edges),
//! imported file ids (`imports` edges of the symbol's file), route ids (`route_handler` edges),
//! data entity ids (graph `data_entity` nodes matched against the symbol's own source span or
//! name, not parsed tokens), and linked test/scenario ids (tests calling the symbol plus
//! scenarios verifying those tests). The symbol's own name/tokens are never a feature.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    Confidence, EdgeKind, Graph, GraphNode, NodeKind, Scope, architecture, digest_value, graph,
    normalize_id, traceability,
};
use crate::workspace::{Tree, sha256_hex};

/// Schema identifier of the redundancy candidate document.
pub const REDUNDANCY_SCHEMA: &str = "coding.redundancy/1";

/// Most symbol signatures entering the pairwise comparison.
pub const MAX_REDUNDANCY_SYMBOLS: usize = 500;
/// How symbol signatures are selected when more than [`MAX_REDUNDANCY_SYMBOLS`] exist:
/// round-robin across ecosystems so one large language cannot starve the others.
pub const SYMBOL_SELECTION_STRATEGY: &str = "round_robin_by_ecosystem";
/// How structural candidates are selected when more than [`MAX_CANDIDATES_PER_KIND`] qualify:
/// round-robin across ecosystems so one language cannot fill the per-kind cap alone.
pub const CANDIDATE_SELECTION_STRATEGY: &str = "round_robin_by_ecosystem";
/// Most component records entering the pairwise comparison.
pub const MAX_REDUNDANCY_COMPONENTS: usize = 500;
/// Most parsed scenarios entering the pairwise comparison.
pub const MAX_REDUNDANCY_SCENARIOS: usize = 500;
/// Most pairwise comparisons (across every kind) one request evaluates; split into the fixed
/// per-phase shares below.
pub const MAX_PAIR_COMPARISONS: usize = 125_000;
/// Fixed share of [`MAX_PAIR_COMPARISONS`] for structural symbol pairs (50%).
pub const MAX_STRUCTURAL_PAIR_COMPARISONS: usize = MAX_PAIR_COMPARISONS / 2;
/// Fixed share of [`MAX_PAIR_COMPARISONS`] for component pairs (25%).
pub const MAX_COMPONENT_PAIR_COMPARISONS: usize = MAX_PAIR_COMPARISONS / 4;
/// Fixed share of [`MAX_PAIR_COMPARISONS`] for scenario pairs (25%; the remainder so the shares
/// always sum exactly to [`MAX_PAIR_COMPARISONS`]).
pub const MAX_SCENARIO_PAIR_COMPARISONS: usize =
    MAX_PAIR_COMPARISONS - MAX_STRUCTURAL_PAIR_COMPARISONS - MAX_COMPONENT_PAIR_COMPARISONS;
/// Most candidates kept per kind.
pub const MAX_CANDIDATES_PER_KIND: usize = 100;
/// Most candidates emitted in total across all kinds.
pub const MAX_CANDIDATES: usize = 300;

/// Minimum shared signature features for a structural symbol candidate.
pub const MIN_STRUCTURAL_SHARED_FEATURES: usize = 3;
/// Minimum containment (basis points) for a structural symbol candidate.
pub const MIN_STRUCTURAL_CONTAINMENT_BP: u32 = 6_000;
/// Minimum shared features for a component candidate.
pub const MIN_COMPONENT_SHARED_FEATURES: usize = 2;
/// Minimum containment (basis points) for a component candidate.
pub const MIN_COMPONENT_CONTAINMENT_BP: u32 = 6_000;
/// Minimum normalized step shingle size for scenarios.
pub const SCENARIO_SHINGLE_TOKENS: usize = 2;
/// Minimum shared shingles for a scenario candidate.
pub const MIN_SCENARIO_SHARED_FEATURES: usize = 2;
/// Minimum containment (basis points) for a scenario candidate.
pub const MIN_SCENARIO_CONTAINMENT_BP: u32 = 6_000;

/// The scope filter echoed back on the document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

impl From<&Scope> for RedundancyScope {
    fn from(scope: &Scope) -> Self {
        Self {
            path_prefix: scope.path_prefix.clone(),
            include: scope.include.clone(),
            exclude: scope.exclude.clone(),
            languages: scope.languages.clone(),
        }
    }
}

/// Fixed thresholds and caps that produced a document (also documented in the module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyLimits {
    pub max_symbols: usize,
    pub max_components: usize,
    pub max_scenarios: usize,
    pub max_pair_comparisons: usize,
    /// Fixed maximum structural symbol pair comparisons (additive; 50% share).
    #[serde(default)]
    pub max_structural_pair_comparisons: usize,
    /// Fixed maximum component pair comparisons (additive; 25% share).
    #[serde(default)]
    pub max_component_pair_comparisons: usize,
    /// Fixed maximum scenario pair comparisons (additive; 25% share).
    #[serde(default)]
    pub max_scenario_pair_comparisons: usize,
    pub max_candidates_per_kind: usize,
    pub max_candidates: usize,
    pub min_shared_features: usize,
    pub min_containment_bp: u32,
    pub component_min_shared_features: usize,
    pub component_min_containment_bp: u32,
    pub scenario_shingle_tokens: usize,
    pub scenario_min_shared_features: usize,
    pub scenario_min_containment_bp: u32,
    /// Symbol selection strategy when the symbol cap applies (additive field).
    #[serde(default)]
    pub symbol_selection: String,
    /// Structural candidate selection strategy when the per-kind cap applies (additive field).
    #[serde(default)]
    pub candidate_selection: String,
}

#[must_use]
pub fn limits() -> RedundancyLimits {
    RedundancyLimits {
        max_symbols: MAX_REDUNDANCY_SYMBOLS,
        max_components: MAX_REDUNDANCY_COMPONENTS,
        max_scenarios: MAX_REDUNDANCY_SCENARIOS,
        max_pair_comparisons: MAX_PAIR_COMPARISONS,
        max_structural_pair_comparisons: MAX_STRUCTURAL_PAIR_COMPARISONS,
        max_component_pair_comparisons: MAX_COMPONENT_PAIR_COMPARISONS,
        max_scenario_pair_comparisons: MAX_SCENARIO_PAIR_COMPARISONS,
        max_candidates_per_kind: MAX_CANDIDATES_PER_KIND,
        max_candidates: MAX_CANDIDATES,
        min_shared_features: MIN_STRUCTURAL_SHARED_FEATURES,
        min_containment_bp: MIN_STRUCTURAL_CONTAINMENT_BP,
        component_min_shared_features: MIN_COMPONENT_SHARED_FEATURES,
        component_min_containment_bp: MIN_COMPONENT_CONTAINMENT_BP,
        scenario_shingle_tokens: SCENARIO_SHINGLE_TOKENS,
        scenario_min_shared_features: MIN_SCENARIO_SHARED_FEATURES,
        scenario_min_containment_bp: MIN_SCENARIO_CONTAINMENT_BP,
        symbol_selection: SYMBOL_SELECTION_STRATEGY.to_owned(),
        candidate_selection: CANDIDATE_SELECTION_STRATEGY.to_owned(),
    }
}

/// What two endpoints of a candidate are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundancyKind {
    /// Two symbols with similar structural signatures in the same ecosystem.
    Structural,
    /// Two architecture components with similar dependency/route sets.
    Component,
    /// Two Gherkin scenarios with similar normalized step shingles.
    Scenario,
}

impl RedundancyKind {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Structural => "structural",
            Self::Component => "component",
            Self::Scenario => "scenario",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Component => 1,
            Self::Scenario => 2,
        }
    }
}

/// One side of a candidate pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyEndpoint {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Inclusive `[start_line, end_line]`; `[0, 0]` when the endpoint is not line-anchored
    /// (architecture components).
    pub lines: [u32; 2],
}

/// Shared graph/feature ids backing a candidate (`...ids` in the wire contract).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_entities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenarios: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_shingles: Vec<String>,
}

/// One structural-redundancy candidate pair. Candidate only, never a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyCandidate {
    pub id: String,
    pub kind: RedundancyKind,
    pub left: RedundancyEndpoint,
    pub right: RedundancyEndpoint,
    pub shared_features: usize,
    pub similarity_bp: u32,
    pub evidence: RedundancyEvidence,
    pub reason: String,
}

/// Per-language (ecosystem) symbol selection coverage; additive to `coding.redundancy/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyLanguageSymbols {
    /// Ecosystem label (`javascript` covers js/ts/jsx/tsx; other languages use their lowercased
    /// language name).
    pub language: String,
    /// Symbol signatures with features available before the symbol cap was applied.
    pub symbols_available: usize,
    /// Symbol signatures selected into structural comparison for this language.
    pub symbols_considered: usize,
    /// True when this language lost symbols to the cap.
    #[serde(default)]
    pub truncated: bool,
}

/// Per-language (ecosystem) structural candidate coverage; additive to `coding.redundancy/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyLanguageCandidates {
    /// Ecosystem label, mirroring [`RedundancyLanguageSymbols::language`].
    pub language: String,
    /// Qualifying structural candidate pairs available for this language before the per-kind cap.
    pub candidates_available: usize,
    /// Structural candidate pairs selected into the document for this language.
    pub candidates_considered: usize,
    /// True when this language lost candidates to the per-kind cap or its pair scan ended at the
    /// pair budget before every pair was compared.
    #[serde(default)]
    pub truncated: bool,
}

/// The `coding.redundancy/1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundancyReport {
    pub schema: String,
    pub digest: String,
    pub scope: RedundancyScope,
    pub symbols_considered: usize,
    /// Per-language symbol coverage (additive field; empty when no symbols were considered).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols_by_language: Vec<RedundancyLanguageSymbols>,
    /// Per-language structural candidate coverage (additive field; empty when no symbols were
    /// considered).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates_by_language: Vec<RedundancyLanguageCandidates>,
    pub candidates: Vec<RedundancyCandidate>,
    pub truncated: bool,
    pub limits: RedundancyLimits,
}

/// Build the redundancy document for the files `scope` selects from `tree`.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn document(tree: &Tree, scope: &Scope) -> Result<RedundancyReport, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    Ok(compute(&graph, &selected, scope))
}

/// Compute the redundancy report from an already-built graph and the selected files.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded pipeline over three candidate families.
pub fn compute(graph_doc: &Graph, files: &BTreeMap<&str, &str>, scope: &Scope) -> RedundancyReport {
    let mut truncated = graph_doc.truncated;
    // One shared pool; each phase is capped inside itself at its fixed share of
    // MAX_PAIR_COMPARISONS (structural, component, scenario), so no phase can starve another.
    let mut remaining_pairs = MAX_PAIR_COMPARISONS;

    let selection = build_symbol_signatures(graph_doc, files);
    truncated |= selection.truncated;

    let structural =
        structural_candidates(&selection.signatures, &mut remaining_pairs, &mut truncated);
    let mut candidates = structural.candidates;
    candidates.extend(component_candidates(
        graph_doc,
        files,
        &mut remaining_pairs,
        &mut truncated,
    ));
    candidates.extend(scenario_candidates(
        files,
        &mut remaining_pairs,
        &mut truncated,
    ));

    candidates.sort_by(compare_candidates);
    candidates.dedup_by(|a, b| a.id == b.id);
    if candidates.len() > MAX_CANDIDATES {
        candidates.truncate(MAX_CANDIDATES);
        truncated = true;
    }

    let mut report = RedundancyReport {
        schema: REDUNDANCY_SCHEMA.to_owned(),
        digest: String::new(),
        scope: RedundancyScope::from(scope),
        symbols_considered: selection.considered,
        symbols_by_language: selection.by_language,
        candidates_by_language: structural.by_language,
        candidates,
        truncated,
        limits: limits(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn compare_candidates(
    left: &RedundancyCandidate,
    right: &RedundancyCandidate,
) -> std::cmp::Ordering {
    right
        .similarity_bp
        .cmp(&left.similarity_bp)
        .then_with(|| right.shared_features.cmp(&left.shared_features))
        .then_with(|| left.kind.rank().cmp(&right.kind.rank()))
        .then_with(|| left.id.cmp(&right.id))
}

fn ratio_bp(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = numerator.saturating_mul(10_000) / denominator;
    u32::try_from(scaled.min(10_000)).unwrap_or(10_000)
}

fn stable_candidate_id(kind: &str, left_key: &str, right_key: &str) -> String {
    let (first, second) = if left_key <= right_key {
        (left_key, right_key)
    } else {
        (right_key, left_key)
    };
    let digest = sha256_hex(format!("{kind}\n{first}\n{second}").as_bytes());
    format!("{kind}:{}", &digest[..16])
}

fn ecosystem(language: Option<&str>) -> String {
    let lower = language.unwrap_or("unknown").to_ascii_lowercase();
    match lower.as_str() {
        "javascript" | "typescript" | "tsx" | "jsx" => "javascript".to_owned(),
        _ => lower,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Structural symbol signatures
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct SymbolSignature {
    node_id: String,
    path: String,
    symbol: String,
    language: String,
    lines: [u32; 2],
    calls: BTreeSet<String>,
    imports: BTreeSet<String>,
    routes: BTreeSet<String>,
    data_entities: BTreeSet<String>,
    tests: BTreeSet<String>,
    scenarios: BTreeSet<String>,
    features: BTreeSet<String>,
}

struct SymbolSelection {
    signatures: Vec<SymbolSignature>,
    considered: usize,
    truncated: bool,
    by_language: Vec<RedundancyLanguageSymbols>,
}

/// Pick up to [`MAX_REDUNDANCY_SYMBOLS`] signatures round-robin across ecosystems, preserving
/// each ecosystem's deterministic `node_id` order. Total selected stays capped, so structural
/// pairwise comparisons remain within `C(500, 2) = 124_750` and the structural phase's fixed
/// share [`MAX_STRUCTURAL_PAIR_COMPARISONS`] bounds actual comparisons.
fn select_fair_symbols(signatures: Vec<SymbolSignature>) -> SymbolSelection {
    let mut groups: BTreeMap<String, Vec<SymbolSignature>> = BTreeMap::new();
    for signature in signatures {
        groups
            .entry(signature.language.clone())
            .or_default()
            .push(signature);
    }
    let keys: Vec<String> = groups.keys().cloned().collect();
    let mut cursors = vec![0usize; keys.len()];
    let mut selected: Vec<SymbolSignature> = Vec::with_capacity(MAX_REDUNDANCY_SYMBOLS);
    while selected.len() < MAX_REDUNDANCY_SYMBOLS {
        let mut progressed = false;
        for (position, key) in keys.iter().enumerate() {
            if selected.len() >= MAX_REDUNDANCY_SYMBOLS {
                break;
            }
            let Some(group) = groups.get(key) else {
                continue;
            };
            if let Some(signature) = group.get(cursors[position]) {
                selected.push(signature.clone());
                cursors[position] += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    selected.sort_by(|a, b| {
        (a.language.as_str(), a.node_id.as_str()).cmp(&(b.language.as_str(), b.node_id.as_str()))
    });
    let mut by_language = Vec::with_capacity(keys.len());
    let mut truncated = false;
    for (position, key) in keys.iter().enumerate() {
        let available = groups.get(key).map_or(0, Vec::len);
        let considered = cursors[position].min(available);
        let language_truncated = considered < available;
        truncated |= language_truncated;
        by_language.push(RedundancyLanguageSymbols {
            language: key.clone(),
            symbols_available: available,
            symbols_considered: considered,
            truncated: language_truncated,
        });
    }
    SymbolSelection {
        considered: selected.len(),
        signatures: selected,
        truncated,
        by_language,
    }
}

#[allow(clippy::too_many_lines)] // reason: one graph index pass building every symbol signature.
fn build_symbol_signatures(graph_doc: &Graph, files: &BTreeMap<&str, &str>) -> SymbolSelection {
    let node_kind: BTreeMap<&str, NodeKind> = graph_doc
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.kind))
        .collect();

    let mut file_imports: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut route_handlers: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut symbol_calls: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut test_calls: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut scenario_stable: BTreeMap<&str, String> = BTreeMap::new();
    let mut test_scenarios: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for node in &graph_doc.nodes {
        if node.kind == NodeKind::Scenario {
            scenario_stable.insert(node.id.as_str(), scenario_stable_id(node));
        }
    }

    for edge in &graph_doc.edges {
        match edge.kind {
            EdgeKind::Imports => {
                if let Some(from_file) = edge.from.strip_prefix("file:") {
                    file_imports
                        .entry(from_file)
                        .or_default()
                        .insert(edge.to.clone());
                }
            }
            EdgeKind::RouteHandler => {
                if edge.confidence != Confidence::Candidate {
                    route_handlers
                        .entry(edge.to.as_str())
                        .or_default()
                        .insert(edge.from.clone());
                }
            }
            EdgeKind::Calls => {
                if edge.confidence == Confidence::Candidate {
                    continue;
                }
                symbol_calls
                    .entry(edge.from.as_str())
                    .or_default()
                    .insert(edge.to.clone());
                if node_kind.get(edge.from.as_str()) == Some(&NodeKind::Test) {
                    test_calls
                        .entry(edge.to.as_str())
                        .or_default()
                        .insert(edge.from.clone());
                }
            }
            EdgeKind::Verifies => {
                if let Some(stable) = scenario_stable.get(edge.from.as_str()) {
                    test_scenarios
                        .entry(edge.to.clone())
                        .or_default()
                        .insert(stable.clone());
                }
            }
            _ => {}
        }
    }

    let entities: Vec<(String, String)> = graph_doc
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::DataEntity)
        .map(|node| (node.id.clone(), node.name.clone()))
        .collect();

    let mut signatures: Vec<SymbolSignature> = Vec::new();
    for node in &graph_doc.nodes {
        if node.kind != NodeKind::Symbol {
            continue;
        }
        let path = node.path.clone().unwrap_or_default();
        let calls = symbol_calls
            .get(node.id.as_str())
            .cloned()
            .unwrap_or_default();
        let imports = file_imports.get(path.as_str()).cloned().unwrap_or_default();
        let routes = route_handlers
            .get(node.id.as_str())
            .cloned()
            .unwrap_or_default();
        let tests = test_calls
            .get(node.id.as_str())
            .cloned()
            .unwrap_or_default();
        let mut scenarios = BTreeSet::new();
        for test_id in &tests {
            if let Some(linked) = test_scenarios.get(test_id) {
                scenarios.extend(linked.iter().cloned());
            }
        }
        let data_entities = match_data_entities(node, files, &entities);

        let mut features = BTreeSet::new();
        for id in &calls {
            features.insert(format!("call|{id}"));
        }
        for id in &imports {
            features.insert(format!("import|{id}"));
        }
        for id in &routes {
            features.insert(format!("route|{id}"));
        }
        for id in &data_entities {
            features.insert(format!("data|{id}"));
        }
        for id in &tests {
            features.insert(format!("test|{id}"));
        }
        for id in &scenarios {
            features.insert(format!("scenario|{id}"));
        }
        if features.is_empty() {
            continue;
        }
        let start = node.start_line.unwrap_or(0);
        let end = node.end_line.unwrap_or(start);
        signatures.push(SymbolSignature {
            node_id: node.id.clone(),
            path,
            symbol: node.qualified.clone().unwrap_or_else(|| node.name.clone()),
            language: ecosystem(node.language.as_deref()),
            lines: [start, end],
            calls,
            imports,
            routes,
            data_entities,
            tests,
            scenarios,
            features,
        });
    }

    signatures.sort_by(|a, b| {
        (a.language.as_str(), a.node_id.as_str()).cmp(&(b.language.as_str(), b.node_id.as_str()))
    });
    select_fair_symbols(signatures)
}

fn scenario_stable_id(node: &GraphNode) -> String {
    let slug = node
        .attrs
        .get("verify")
        .cloned()
        .unwrap_or_else(|| normalize_id(&node.name));
    let path = node.path.as_deref().unwrap_or("");
    format!("scenario:{path}#{slug}")
}

fn match_data_entities(
    node: &GraphNode,
    files: &BTreeMap<&str, &str>,
    entities: &[(String, String)],
) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    if entities.is_empty() {
        return matched;
    }
    let mut text = format!(
        "{} {}",
        node.name,
        node.qualified.as_deref().unwrap_or_default()
    );
    if let Some(path) = node.path.as_deref()
        && let Some(source) = files.get(path)
    {
        let start = node.start_line.unwrap_or(1).saturating_sub(1);
        let end = node.end_line.unwrap_or(start.saturating_add(1));
        let lines: Vec<&str> = source.lines().collect();
        let start_usize = usize::try_from(start)
            .unwrap_or(usize::MAX)
            .min(lines.len());
        let end_usize = usize::try_from(end).unwrap_or(usize::MAX).min(lines.len());
        if start_usize < end_usize {
            text.push('\n');
            text.push_str(&lines[start_usize..end_usize].join("\n"));
        }
    }
    let tokens = token_lookup(&text);
    for (id, name) in entities {
        let normalized = normalize_name(name);
        if normalized.is_empty() {
            continue;
        }
        let singular = singularize(&normalized);
        if tokens.contains(&normalized) || tokens.contains(&singular) {
            matched.insert(id.clone());
        }
    }
    matched
}

fn normalize_name(text: &str) -> String {
    text.chars()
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

fn token_lookup(text: &str) -> BTreeSet<String> {
    let tokens = ident_tokens(text);
    let mut set = BTreeSet::new();
    for (index, token) in tokens.iter().enumerate() {
        set.insert(token.clone());
        set.insert(singularize(token));
        if let Some(next) = tokens.get(index + 1) {
            let pair = format!("{token}{next}");
            set.insert(singularize(&pair));
            set.insert(pair);
        }
    }
    set
}

fn ident_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut previous_lower_or_digit = false;
    for character in text.chars() {
        if character.is_alphanumeric() {
            if character.is_uppercase() && previous_lower_or_digit && !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            for lower in character.to_lowercase() {
                current.push(lower);
            }
            previous_lower_or_digit = character.is_lowercase() || character.is_ascii_digit();
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            previous_lower_or_digit = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[derive(Debug, Clone, Copy)]
struct StructuralPairHit {
    left: usize,
    right: usize,
    shared: usize,
    similarity_bp: u32,
}

struct StructuralCandidateSelection {
    candidates: Vec<RedundancyCandidate>,
    by_language: Vec<RedundancyLanguageCandidates>,
}

#[allow(clippy::too_many_lines)] // reason: bounded per-ecosystem scan, fair selection and evidence build.
fn structural_candidates(
    signatures: &[SymbolSignature],
    remaining_pairs: &mut usize,
    truncated: &mut bool,
) -> StructuralCandidateSelection {
    let mut by_ecosystem: BTreeMap<&str, Vec<&SymbolSignature>> = BTreeMap::new();
    for signature in signatures {
        by_ecosystem
            .entry(signature.language.as_str())
            .or_default()
            .push(signature);
    }
    for group in by_ecosystem.values_mut() {
        group.sort_by(|a, b| {
            (a.path.as_str(), a.lines[0], a.lines[1], a.node_id.as_str()).cmp(&(
                b.path.as_str(),
                b.lines[0],
                b.lines[1],
                b.node_id.as_str(),
            ))
        });
    }

    // Phase 1: deterministic qualifying-pair scan. Only compact indices and scores are queued
    // (never full candidates), so memory stays bounded by the structural pair budget. Pairs
    // are yielded round-robin across ecosystems in deterministic language order so one dense
    // ecosystem cannot exhaust the structural share before the others are compared.
    let languages: Vec<&str> = by_ecosystem.keys().copied().collect();
    let groups: Vec<&[&SymbolSignature]> = languages
        .iter()
        .map(|language| by_ecosystem.get(*language).map_or(&[][..], Vec::as_slice))
        .collect();
    let totals: Vec<usize> = groups
        .iter()
        .map(|group| group.len().saturating_mul(group.len().saturating_sub(1)) / 2)
        .collect();
    let mut cursors: Vec<Option<(usize, usize)>> = groups
        .iter()
        .map(|group| if group.len() >= 2 { Some((0, 1)) } else { None })
        .collect();
    let mut compared = vec![0usize; languages.len()];
    let mut hit_lists: Vec<Vec<StructuralPairHit>> = vec![Vec::new(); languages.len()];
    let mut phase_budget = (*remaining_pairs).min(MAX_STRUCTURAL_PAIR_COMPARISONS);
    let phase_start = phase_budget;
    loop {
        let mut progressed = false;
        for (position, group) in groups.iter().enumerate() {
            if phase_budget == 0 {
                break;
            }
            let Some((i, j)) = cursors[position] else {
                continue;
            };
            progressed = true;
            let left = group[i];
            let right = group[j];
            phase_budget -= 1;
            compared[position] += 1;
            let shared = left.features.intersection(&right.features).count();
            if shared >= MIN_STRUCTURAL_SHARED_FEATURES {
                let min_len = left.features.len().min(right.features.len());
                let similarity_bp = ratio_bp(shared, min_len);
                if similarity_bp >= MIN_STRUCTURAL_CONTAINMENT_BP {
                    hit_lists[position].push(StructuralPairHit {
                        left: i,
                        right: j,
                        shared,
                        similarity_bp,
                    });
                }
            }
            let len = group.len();
            cursors[position] = if j + 1 < len {
                Some((i, j + 1))
            } else if i + 2 < len {
                Some((i + 1, i + 2))
            } else {
                None
            };
        }
        if !progressed || phase_budget == 0 {
            break;
        }
    }
    *remaining_pairs = (*remaining_pairs).saturating_sub(phase_start - phase_budget);
    let incomplete: BTreeSet<&str> = languages
        .iter()
        .enumerate()
        .filter_map(|(position, language)| {
            (compared[position] < totals[position]).then_some(*language)
        })
        .collect();
    if !incomplete.is_empty() {
        *truncated = true;
    }

    // Phase 2: round-robin across ecosystems in deterministic language order so every language
    // with qualifying pairs gets its turn before any one fills the per-kind cap.
    let mut selection_cursors = vec![0usize; languages.len()];
    let mut selected: Vec<(usize, StructuralPairHit)> = Vec::new();
    while selected.len() < MAX_CANDIDATES_PER_KIND {
        let mut progressed = false;
        for (position, queue) in hit_lists.iter().enumerate() {
            if selected.len() >= MAX_CANDIDATES_PER_KIND {
                break;
            }
            if let Some(hit) = queue.get(selection_cursors[position]).copied() {
                selection_cursors[position] += 1;
                selected.push((position, hit));
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut candidates: Vec<RedundancyCandidate> = Vec::with_capacity(selected.len());
    for (position, hit) in selected {
        let group = groups[position];
        let left = group[hit.left];
        let right = group[hit.right];
        let union_len = left.features.len() + right.features.len() - hit.shared;
        let jaccard_bp = ratio_bp(hit.shared, union_len);
        let (left_sig, right_sig) = if left.node_id <= right.node_id {
            (left, right)
        } else {
            (right, left)
        };
        let evidence = RedundancyEvidence {
            calls: shared_sorted(&left_sig.calls, &right_sig.calls),
            imports: shared_sorted(&left_sig.imports, &right_sig.imports),
            routes: shared_sorted(&left_sig.routes, &right_sig.routes),
            data_entities: shared_sorted(&left_sig.data_entities, &right_sig.data_entities),
            tests: shared_sorted(&left_sig.tests, &right_sig.tests),
            scenarios: shared_sorted(&left_sig.scenarios, &right_sig.scenarios),
            ..RedundancyEvidence::default()
        };
        candidates.push(RedundancyCandidate {
            id: stable_candidate_id("structural", &left.node_id, &right.node_id),
            kind: RedundancyKind::Structural,
            left: RedundancyEndpoint {
                path: left_sig.path.clone(),
                symbol: Some(left_sig.symbol.clone()),
                lines: left_sig.lines,
            },
            right: RedundancyEndpoint {
                path: right_sig.path.clone(),
                symbol: Some(right_sig.symbol.clone()),
                lines: right_sig.lines,
            },
            shared_features: hit.shared,
            similarity_bp: hit.similarity_bp,
            evidence,
            reason: format!(
                "{} shared structural features of min({}, {}) \
                 ({} bp containment, {jaccard_bp} bp jaccard); structural \
                 candidate only, not semantic equivalence — adjudicate before merging",
                hit.shared,
                left_sig.features.len(),
                right_sig.features.len(),
                hit.similarity_bp
            ),
        });
    }

    let mut by_language = Vec::with_capacity(languages.len());
    for (position, language) in languages.iter().enumerate() {
        let available = hit_lists[position].len();
        let considered = selection_cursors[position];
        let language_truncated = considered < available || incomplete.contains(language);
        if language_truncated {
            *truncated = true;
        }
        by_language.push(RedundancyLanguageCandidates {
            language: (*language).to_owned(),
            candidates_available: available,
            candidates_considered: considered,
            truncated: language_truncated,
        });
    }

    StructuralCandidateSelection {
        candidates,
        by_language,
    }
}

fn shared_sorted(left: &BTreeSet<String>, right: &BTreeSet<String>) -> Vec<String> {
    left.intersection(right).cloned().collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Component dependency/route candidates
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ComponentSignature {
    key: String,
    path: String,
    symbol: String,
    dependencies: BTreeSet<String>,
    routes: BTreeSet<String>,
    features: BTreeSet<String>,
}

#[allow(clippy::too_many_lines)] // reason: one architecture build plus bounded pairwise loop.
fn component_candidates(
    graph_doc: &Graph,
    files: &BTreeMap<&str, &str>,
    remaining_pairs: &mut usize,
    truncated: &mut bool,
) -> Vec<RedundancyCandidate> {
    let bundle = architecture::build(graph_doc, files);
    let mut routes_by_component: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for interface in &bundle.interfaces {
        if let Some(component) = interface.component.as_deref() {
            routes_by_component
                .entry(component)
                .or_default()
                .insert(interface.id.clone());
        }
    }
    let mut signatures: Vec<ComponentSignature> = Vec::new();
    for component in &bundle.components {
        let dependencies: BTreeSet<String> = component.dependencies.iter().cloned().collect();
        let routes = routes_by_component
            .get(component.id.as_str())
            .cloned()
            .unwrap_or_default();
        let mut features = BTreeSet::new();
        for id in &dependencies {
            features.insert(format!("dependency|{id}"));
        }
        for id in &routes {
            features.insert(format!("route|{id}"));
        }
        if features.is_empty() {
            continue;
        }
        signatures.push(ComponentSignature {
            key: component.id.clone(),
            path: component.path.clone(),
            symbol: component.name.clone(),
            dependencies,
            routes,
            features,
        });
    }
    signatures.sort_by(|a, b| a.key.cmp(&b.key));
    if signatures.len() > MAX_REDUNDANCY_COMPONENTS {
        signatures.truncate(MAX_REDUNDANCY_COMPONENTS);
        *truncated = true;
    }

    let mut phase_budget = (*remaining_pairs).min(MAX_COMPONENT_PAIR_COMPARISONS);
    let phase_start = phase_budget;
    let mut candidates: Vec<RedundancyCandidate> = Vec::new();
    'pairs: for i in 0..signatures.len() {
        for j in (i + 1)..signatures.len() {
            if phase_budget == 0 {
                *truncated = true;
                break 'pairs;
            }
            phase_budget -= 1;
            let left = &signatures[i];
            let right = &signatures[j];
            let shared = left.features.intersection(&right.features).count();
            if shared < MIN_COMPONENT_SHARED_FEATURES {
                continue;
            }
            let min_len = left.features.len().min(right.features.len());
            let similarity_bp = ratio_bp(shared, min_len);
            if similarity_bp < MIN_COMPONENT_CONTAINMENT_BP {
                continue;
            }
            if candidates.len() >= MAX_CANDIDATES_PER_KIND {
                *truncated = true;
                break 'pairs;
            }
            let union_len = left.features.len() + right.features.len() - shared;
            let jaccard_bp = ratio_bp(shared, union_len);
            candidates.push(RedundancyCandidate {
                id: stable_candidate_id("component", &left.key, &right.key),
                kind: RedundancyKind::Component,
                left: RedundancyEndpoint {
                    path: left.path.clone(),
                    symbol: Some(left.symbol.clone()),
                    lines: [0, 0],
                },
                right: RedundancyEndpoint {
                    path: right.path.clone(),
                    symbol: Some(right.symbol.clone()),
                    lines: [0, 0],
                },
                shared_features: shared,
                similarity_bp,
                evidence: RedundancyEvidence {
                    dependencies: shared_sorted(&left.dependencies, &right.dependencies),
                    routes: shared_sorted(&left.routes, &right.routes),
                    ..RedundancyEvidence::default()
                },
                reason: format!(
                    "{shared} shared component dependency/route features of min({}, {}) \
                     ({similarity_bp} bp containment, {jaccard_bp} bp jaccard); component \
                     candidate only, not semantic equivalence — adjudicate before merging",
                    left.features.len(),
                    right.features.len()
                ),
            });
        }
    }
    *remaining_pairs = (*remaining_pairs).saturating_sub(phase_start - phase_budget);
    candidates
}

// ─────────────────────────────────────────────────────────────────────────────
// Gherkin scenario step-shingle candidates
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct RawScenario {
    path: String,
    name: String,
    verify: Option<String>,
    line: u32,
    shingles: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ScenarioSignature {
    key: String,
    path: String,
    name: String,
    line: u32,
    shingles: BTreeSet<String>,
}

fn scenario_step_shingles(steps: &[String]) -> BTreeSet<String> {
    let mut shingles = BTreeSet::new();
    for step in steps {
        let tokens: Vec<String> = step
            .split(|character: char| !character.is_alphanumeric())
            .filter(|token| !token.is_empty())
            .map(|token| {
                if token.chars().all(|character| character.is_ascii_digit()) {
                    "#".to_owned()
                } else {
                    token.to_ascii_lowercase()
                }
            })
            .collect();
        if tokens.is_empty() {
            continue;
        }
        if tokens.len() < SCENARIO_SHINGLE_TOKENS {
            shingles.insert(tokens[0].clone());
        } else {
            for window in tokens.windows(SCENARIO_SHINGLE_TOKENS) {
                shingles.insert(window.join(" "));
            }
        }
    }
    shingles
}

#[allow(clippy::too_many_lines)] // reason: one parse, stable-key pass and bounded pairwise loop.
fn scenario_candidates(
    files: &BTreeMap<&str, &str>,
    remaining_pairs: &mut usize,
    truncated: &mut bool,
) -> Vec<RedundancyCandidate> {
    let docs = traceability::parse_features(files);
    let mut raw: Vec<RawScenario> = Vec::new();
    for feature in docs {
        for scenario in feature.scenarios {
            let shingles = scenario_step_shingles(&scenario.steps);
            if shingles.is_empty() {
                continue;
            }
            raw.push(RawScenario {
                path: scenario.path,
                name: scenario.name,
                verify: scenario.verify,
                line: scenario.line,
                shingles,
            });
        }
    }
    raw.sort_by(|a, b| {
        (a.path.as_str(), a.line, a.name.as_str()).cmp(&(b.path.as_str(), b.line, b.name.as_str()))
    });

    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut signatures: Vec<ScenarioSignature> = Vec::new();
    for scenario in raw {
        let base = format!(
            "{}#{}#{}",
            scenario.path,
            normalize_id(&scenario.name),
            scenario
                .verify
                .as_deref()
                .map_or_else(String::new, normalize_id)
        );
        let count = seen.entry(base.clone()).or_insert(0);
        *count += 1;
        let key = if *count == 1 {
            base
        } else {
            format!("{base}#{}", *count)
        };
        signatures.push(ScenarioSignature {
            key,
            path: scenario.path,
            name: scenario.name,
            line: scenario.line,
            shingles: scenario.shingles,
        });
    }
    signatures.sort_by(|a, b| a.key.cmp(&b.key));
    if signatures.len() > MAX_REDUNDANCY_SCENARIOS {
        signatures.truncate(MAX_REDUNDANCY_SCENARIOS);
        *truncated = true;
    }

    let mut phase_budget = (*remaining_pairs).min(MAX_SCENARIO_PAIR_COMPARISONS);
    let phase_start = phase_budget;
    let mut candidates: Vec<RedundancyCandidate> = Vec::new();
    'pairs: for i in 0..signatures.len() {
        for j in (i + 1)..signatures.len() {
            if phase_budget == 0 {
                *truncated = true;
                break 'pairs;
            }
            phase_budget -= 1;
            let left = &signatures[i];
            let right = &signatures[j];
            let shared = left.shingles.intersection(&right.shingles).count();
            if shared < MIN_SCENARIO_SHARED_FEATURES {
                continue;
            }
            let min_len = left.shingles.len().min(right.shingles.len());
            let similarity_bp = ratio_bp(shared, min_len);
            if similarity_bp < MIN_SCENARIO_CONTAINMENT_BP {
                continue;
            }
            if candidates.len() >= MAX_CANDIDATES_PER_KIND {
                *truncated = true;
                break 'pairs;
            }
            let union_len = left.shingles.len() + right.shingles.len() - shared;
            let jaccard_bp = ratio_bp(shared, union_len);
            candidates.push(RedundancyCandidate {
                id: stable_candidate_id("scenario", &left.key, &right.key),
                kind: RedundancyKind::Scenario,
                left: RedundancyEndpoint {
                    path: left.path.clone(),
                    symbol: Some(left.name.clone()),
                    lines: [left.line, left.line],
                },
                right: RedundancyEndpoint {
                    path: right.path.clone(),
                    symbol: Some(right.name.clone()),
                    lines: [right.line, right.line],
                },
                shared_features: shared,
                similarity_bp,
                evidence: RedundancyEvidence {
                    step_shingles: shared_sorted(&left.shingles, &right.shingles),
                    ..RedundancyEvidence::default()
                },
                reason: format!(
                    "{shared} shared normalized step shingles of min({}, {}) \
                     ({similarity_bp} bp containment, {jaccard_bp} bp jaccard); scenario \
                     candidate only, not semantic equivalence — adjudicate before merging",
                    left.shingles.len(),
                    right.shingles.len()
                ),
            });
        }
    }
    *remaining_pairs = (*remaining_pairs).saturating_sub(phase_start - phase_budget);
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::Scope;
    use crate::intelligence::tests::tree_of;

    fn report_for(files: &[(&str, &str)]) -> RedundancyReport {
        let tree = tree_of(files);
        document(&tree, &Scope::default()).expect("redundancy")
    }

    #[test]
    fn structurally_similar_methods_with_different_tokens_yield_a_candidate() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY,\n  name text NOT NULL\n);\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper_a() {}\n\
                 pub fn helper_b() {}\n\
                 pub fn list_one() {\n\
                     helper_a();\n\
                     helper_b();\n\
                     let _label = \"items\";\n\
                 }\n\
                 pub fn list_two() {\n\
                     helper_a();\n\
                     helper_b();\n\
                     let _other = \"items\";\n\
                 }\n\
                 pub fn unrelated() {\n\
                     helper_a();\n\
                 }\n",
            ),
        ];
        let report = report_for(&files);
        assert_eq!(report.schema, "coding.redundancy/1");
        assert_eq!(report.candidates.len(), 1, "{:?}", report.candidates);
        let candidate = &report.candidates[0];
        assert_eq!(candidate.kind, RedundancyKind::Structural);
        let left_symbol = candidate.left.symbol.as_deref().unwrap_or_default();
        let right_symbol = candidate.right.symbol.as_deref().unwrap_or_default();
        assert!(
            (left_symbol == "list_one" && right_symbol == "list_two")
                || (left_symbol == "list_two" && right_symbol == "list_one")
        );
        assert_eq!(candidate.left.path, "src/lib.rs");
        assert_eq!(candidate.right.path, "src/lib.rs");
        assert_eq!(candidate.shared_features, 3);
        assert_eq!(candidate.similarity_bp, 10_000);
        assert!(
            candidate
                .evidence
                .data_entities
                .iter()
                .any(|id| id == "table:items")
        );
        assert_eq!(candidate.evidence.calls.len(), 2);
        assert!(candidate.reason.contains("not semantic equivalence"));
        assert_eq!(report.symbols_considered, 3);
        assert!(!report.truncated);
        assert_eq!(report.limits.min_shared_features, 3);
        assert_eq!(report.limits.min_containment_bp, 6_000);
        assert_eq!(
            report.limits.candidate_selection,
            CANDIDATE_SELECTION_STRATEGY.to_owned()
        );
        let accounting: BTreeMap<&str, &RedundancyLanguageCandidates> = report
            .candidates_by_language
            .iter()
            .map(|entry| (entry.language.as_str(), entry))
            .collect();
        let rust = accounting.get("rust").expect("rust candidate accounting");
        assert_eq!(rust.candidates_available, 1);
        assert_eq!(rust.candidates_considered, 1);
        assert!(!rust.truncated);
        assert_eq!(report.digest.len(), 64);
    }

    #[test]
    fn unrelated_methods_do_not_produce_a_candidate() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\nCREATE TABLE orders (id uuid PRIMARY KEY);\n",
            ),
            (
                "src/lib.rs",
                "pub fn alpha() {}\n\
                 pub fn beta() {}\n\
                 pub fn one() { alpha(); let _ = \"items\"; }\n\
                 pub fn two() { beta(); let _ = \"orders\"; }\n",
            ),
        ];
        let report = report_for(&files);
        assert!(report.candidates.is_empty(), "{:?}", report.candidates);
    }

    #[test]
    fn digest_and_candidate_ids_are_deterministic_across_line_moves() {
        let base: Vec<(&'static str, &'static str)> = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY\n);\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper_a() {}\n\
                 pub fn helper_b() {}\n\
                 pub fn list_one() { helper_a(); helper_b(); let _ = \"items\"; }\n\
                 pub fn list_two() { helper_a(); helper_b(); let _ = \"items\"; }\n",
            ),
        ];
        let first = report_for(&base);
        let second = report_for(&base);
        assert_eq!(first, second);
        assert_eq!(first.digest, second.digest);
        let first_id = first.candidates[0].id.clone();

        let shifted: Vec<(&'static str, &'static str)> = vec![
            base[0],
            (
                "src/lib.rs",
                "// a leading comment moved every line down\n\
                 // and another\n\
                 pub fn helper_a() {}\n\
                 pub fn helper_b() {}\n\
                 pub fn list_one() { helper_a(); helper_b(); let _ = \"items\"; }\n\
                 pub fn list_two() { helper_a(); helper_b(); let _ = \"items\"; }\n",
            ),
        ];
        let moved = report_for(&shifted);
        assert_eq!(moved.candidates.len(), 1);
        assert_eq!(moved.candidates[0].id, first_id);
        assert_ne!(
            moved.candidates[0].left.lines,
            first.candidates[0].left.lines
        );
    }

    #[test]
    fn empty_tree_returns_an_empty_document_with_no_fabricated_sections() {
        let report = report_for(&[]);
        assert_eq!(report.schema, "coding.redundancy/1");
        assert_eq!(report.candidates, Vec::<RedundancyCandidate>::new());
        assert_eq!(report.symbols_considered, 0);
        assert!(!report.truncated);
        assert_eq!(report.scope, RedundancyScope::default());
        assert_eq!(report.digest.len(), 64);
    }

    #[test]
    fn candidate_output_truncates_deterministically_at_the_per_kind_cap() {
        use std::fmt::Write as _;
        let mut source = String::from("pub fn helper_a() {}\npub fn helper_b() {}\n");
        for index in 0..20 {
            let _ = writeln!(
                source,
                "pub fn f{index}() {{ helper_a(); helper_b(); let _ = \"items\"; }}"
            );
        }
        let files = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\n",
            ),
            ("src/lib.rs", source.as_str()),
        ];
        let report = report_for(&files);
        assert!(report.truncated);
        assert_eq!(report.candidates.len(), MAX_CANDIDATES_PER_KIND);
        assert!(
            report
                .candidates
                .iter()
                .all(|c| c.kind == RedundancyKind::Structural)
        );
        let again = report_for(&files);
        assert_eq!(report, again);
    }

    #[test]
    fn component_candidates_compare_dependency_and_route_sets() {
        let files: Vec<(&'static str, &'static str)> = vec![
            ("a/pyproject.toml", "[project]\nname = \"a\"\n"),
            ("b/pyproject.toml", "[project]\nname = \"b\"\n"),
            ("x/pyproject.toml", "[project]\nname = \"x\"\n"),
            ("y/pyproject.toml", "[project]\nname = \"y\"\n"),
            ("x/helper.py", "def hx():\n    return 1\n"),
            ("y/helper.py", "def hy():\n    return 2\n"),
            (
                "a/app.py",
                "import x.helper\nimport y.helper\ndef a():\n    return 1\n",
            ),
            (
                "b/app.py",
                "import x.helper\nimport y.helper\ndef b():\n    return 2\n",
            ),
        ];
        let report = report_for(&files);
        let components: Vec<&RedundancyCandidate> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Component)
            .collect();
        assert!(!components.is_empty(), "{:?}", report.candidates);
        let candidate = components[0];
        assert_eq!(candidate.shared_features, 2);
        assert_eq!(candidate.similarity_bp, 10_000);
        assert_eq!(candidate.left.lines, [0, 0]);
        assert_eq!(candidate.evidence.routes, Vec::<String>::new());
        assert_eq!(candidate.evidence.dependencies.len(), 2);
        assert!(candidate.reason.contains("component candidate only"));
    }

    #[test]
    fn scenario_candidates_use_normalized_step_shingles() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "specs/a.feature",
                "Feature: A\n  Scenario: first\n    Given a user\n    When they save the item\n    Then the item exists\n",
            ),
            (
                "specs/b.feature",
                "Feature: B\n  Scenario: second\n    Given a user\n    When they save the item\n    Then the item exists\n",
            ),
            (
                "specs/c.feature",
                "Feature: C\n  Scenario: unrelated\n    Given a browser opens the invoice page\n    Then totals render\n",
            ),
        ];
        let report = report_for(&files);
        let scenarios: Vec<&RedundancyCandidate> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Scenario)
            .collect();
        assert_eq!(scenarios.len(), 1, "{:?}", report.candidates);
        let candidate = scenarios[0];
        assert!(candidate.shared_features >= 3, "{candidate:?}");
        assert_eq!(
            candidate.shared_features,
            candidate.evidence.step_shingles.len(),
            "shared feature count matches the recorded shingles"
        );
        assert_eq!(candidate.similarity_bp, 10_000);
        assert!(candidate.reason.contains("scenario candidate only"));
        assert_eq!(candidate.left.path, "specs/a.feature");
        assert_eq!(candidate.right.path, "specs/b.feature");
    }

    #[test]
    fn fair_symbol_selection_represents_every_ecosystem_under_the_cap() {
        use std::fmt::Write as _;
        let mut typescript = String::from("function helper() {}\n");
        for index in 0..620 {
            let _ = writeln!(typescript, "function f{index}() {{ helper(); }}");
        }
        let files = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper_a() {}\n\
                 pub fn helper_b() {}\n\
                 pub fn rust_one() { helper_a(); helper_b(); let _ = \"items\"; }\n\
                 pub fn rust_two() { helper_a(); helper_b(); let _ = \"items\"; }\n",
            ),
            ("web/app.ts", typescript.as_str()),
        ];
        let report = report_for(&files);
        assert!(report.truncated);
        assert_eq!(report.symbols_considered, MAX_REDUNDANCY_SYMBOLS);
        assert_eq!(
            report.limits.symbol_selection,
            SYMBOL_SELECTION_STRATEGY.to_owned()
        );
        let by_language: BTreeMap<&str, &RedundancyLanguageSymbols> = report
            .symbols_by_language
            .iter()
            .map(|entry| (entry.language.as_str(), entry))
            .collect();
        let javascript = by_language.get("javascript").expect("javascript stats");
        assert_eq!(javascript.symbols_available, 620);
        assert_eq!(javascript.symbols_considered, MAX_REDUNDANCY_SYMBOLS - 2);
        assert!(javascript.truncated);
        let rust = by_language.get("rust").expect("rust stats");
        assert_eq!(rust.symbols_available, 2);
        assert_eq!(rust.symbols_considered, 2);
        assert!(!rust.truncated);
        let rust_candidate = report
            .candidates
            .iter()
            .find(|candidate| {
                candidate.kind == RedundancyKind::Structural
                    && candidate.left.path == "src/lib.rs"
                    && candidate.right.path == "src/lib.rs"
            })
            .unwrap_or_else(|| {
                panic!(
                    "rust symbols were starved out of structural comparison: {:?}",
                    report.candidates
                )
            });
        let symbols = [
            rust_candidate.left.symbol.as_deref().unwrap_or_default(),
            rust_candidate.right.symbol.as_deref().unwrap_or_default(),
        ];
        assert!(
            symbols.contains(&"rust_one") && symbols.contains(&"rust_two"),
            "unexpected rust candidate endpoints: {symbols:?}"
        );
        assert_eq!(report, report_for(&files));
    }

    #[test]
    fn mixed_rust_and_typescript_structural_candidates_are_both_represented() {
        use std::fmt::Write as _;
        let mut typescript = String::from("function h1() {}\nfunction h2() {}\nfunction h3() {}\n");
        for index in 0..20 {
            let _ = writeln!(typescript, "function f{index}() {{ h1(); h2(); h3(); }}");
        }
        let files = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper_a() {}\n\
                 pub fn helper_b() {}\n\
                 pub fn rust_one() { helper_a(); helper_b(); let _ = \"items\"; }\n\
                 pub fn rust_two() { helper_a(); helper_b(); let _ = \"items\"; }\n",
            ),
            ("web/app.ts", typescript.as_str()),
        ];
        let report = report_for(&files);
        assert!(report.truncated);
        assert_eq!(
            report.limits.candidate_selection,
            CANDIDATE_SELECTION_STRATEGY.to_owned()
        );
        assert_eq!(report.candidates.len(), MAX_CANDIDATES_PER_KIND);
        let rust_candidate = report
            .candidates
            .iter()
            .find(|candidate| {
                candidate.kind == RedundancyKind::Structural
                    && candidate.left.path == "src/lib.rs"
                    && candidate.right.path == "src/lib.rs"
                    && [
                        candidate.left.symbol.as_deref(),
                        candidate.right.symbol.as_deref(),
                    ]
                    .contains(&Some("rust_one"))
                    && [
                        candidate.left.symbol.as_deref(),
                        candidate.right.symbol.as_deref(),
                    ]
                    .contains(&Some("rust_two"))
            })
            .unwrap_or_else(|| {
                panic!(
                    "rust structural candidate was starved out of the mixed-language output: {:?}",
                    report.candidates
                )
            });
        assert_eq!(rust_candidate.shared_features, 3);

        let accounting: BTreeMap<&str, &RedundancyLanguageCandidates> = report
            .candidates_by_language
            .iter()
            .map(|entry| (entry.language.as_str(), entry))
            .collect();
        let javascript = accounting
            .get("javascript")
            .expect("javascript candidate accounting");
        assert_eq!(javascript.candidates_available, 190);
        assert_eq!(
            javascript.candidates_considered,
            MAX_CANDIDATES_PER_KIND - 1
        );
        assert!(javascript.truncated);
        let rust = accounting.get("rust").expect("rust candidate accounting");
        assert_eq!(rust.candidates_available, 1);
        assert_eq!(rust.candidates_considered, 1);
        assert!(!rust.truncated);
        assert_eq!(report, report_for(&files));
    }

    #[test]
    fn structural_candidate_cap_is_shared_fairly_across_ecosystems() {
        use std::fmt::Write as _;
        let mut typescript = String::from("function h1() {}\nfunction h2() {}\nfunction h3() {}\n");
        for index in 0..20 {
            let _ = writeln!(typescript, "function t{index}() {{ h1(); h2(); h3(); }}");
        }
        let mut rust = String::from("pub fn helper_a() {}\npub fn helper_b() {}\n");
        for index in 0..20 {
            let _ = writeln!(
                rust,
                "pub fn r{index}() {{ helper_a(); helper_b(); let _ = \"items\"; }}"
            );
        }
        let files = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\n",
            ),
            ("src/lib.rs", rust.as_str()),
            ("web/app.ts", typescript.as_str()),
        ];
        let report = report_for(&files);
        assert!(report.truncated);
        assert_eq!(report.candidates.len(), MAX_CANDIDATES_PER_KIND);
        let accounting: BTreeMap<&str, &RedundancyLanguageCandidates> = report
            .candidates_by_language
            .iter()
            .map(|entry| (entry.language.as_str(), entry))
            .collect();
        let javascript = accounting
            .get("javascript")
            .expect("javascript candidate accounting");
        assert_eq!(javascript.candidates_available, 190);
        assert_eq!(
            javascript.candidates_considered,
            MAX_CANDIDATES_PER_KIND / 2
        );
        assert!(javascript.truncated);
        let rust_accounting = accounting.get("rust").expect("rust candidate accounting");
        assert_eq!(rust_accounting.candidates_available, 190);
        assert_eq!(
            rust_accounting.candidates_considered,
            MAX_CANDIDATES_PER_KIND / 2
        );
        assert!(rust_accounting.truncated);
        let structural_javascript = report
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.kind == RedundancyKind::Structural
                    && candidate.left.path == "web/app.ts"
                    && candidate.right.path == "web/app.ts"
            })
            .count();
        let structural_rust = report
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.kind == RedundancyKind::Structural
                    && candidate.left.path == "src/lib.rs"
                    && candidate.right.path == "src/lib.rs"
            })
            .count();
        assert_eq!(structural_javascript, MAX_CANDIDATES_PER_KIND / 2);
        assert_eq!(structural_rust, MAX_CANDIDATES_PER_KIND / 2);
        assert_eq!(report, report_for(&files));
    }

    fn synthetic_signature(
        node_id: &str,
        path: &str,
        line: u32,
        features: &[&str],
    ) -> SymbolSignature {
        let features: BTreeSet<String> = features.iter().map(|value| (*value).to_owned()).collect();
        SymbolSignature {
            node_id: node_id.to_owned(),
            path: path.to_owned(),
            symbol: node_id.to_owned(),
            language: "rust".to_owned(),
            lines: [line, line],
            calls: features.clone(),
            imports: BTreeSet::new(),
            routes: BTreeSet::new(),
            data_entities: BTreeSet::new(),
            tests: BTreeSet::new(),
            scenarios: BTreeSet::new(),
            features,
        }
    }

    fn signature_groups(groups: &[(&str, usize)]) -> Vec<SymbolSignature> {
        let mut signatures = Vec::new();
        let mut index = 0usize;
        for (language, count) in groups {
            for _ in 0..*count {
                let feature = format!("call|unique_{index}");
                let mut signature = synthetic_signature(
                    &format!("symbol:n{index:04}"),
                    &format!("src/f{index:04}.rs"),
                    u32::try_from(index + 1).expect("line"),
                    &[feature.as_str()],
                );
                signature.language = (*language).to_owned();
                signatures.push(signature);
                index += 1;
            }
        }
        signatures
    }

    #[test]
    fn structural_share_allows_exactly_max_structural_pairs_before_truncating() {
        // [354, 6, 3, 2] compares 62481 + 15 + 3 + 1 = 62500 = MAX_STRUCTURAL_PAIR_COMPARISONS.
        let exact = signature_groups(&[("a", 354), ("b", 6), ("c", 3), ("d", 2)]);
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let selection = structural_candidates(&exact, &mut remaining_pairs, &mut truncated);
        assert!(!truncated);
        assert_eq!(selection.candidates, Vec::<RedundancyCandidate>::new());
        assert_eq!(
            remaining_pairs,
            MAX_PAIR_COMPARISONS - MAX_STRUCTURAL_PAIR_COMPARISONS
        );
        for accounting in &selection.by_language {
            assert_eq!(accounting.candidates_available, 0);
            assert_eq!(accounting.candidates_considered, 0);
            assert!(!accounting.truncated, "{accounting:?}");
        }

        // One more pair (62501) is refused at the fixed share and reported truncated.
        let above = signature_groups(&[("a", 354), ("b", 6), ("c", 3), ("d", 2), ("e", 2)]);
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let selection = structural_candidates(&above, &mut remaining_pairs, &mut truncated);
        assert!(truncated);
        assert_eq!(selection.candidates, Vec::<RedundancyCandidate>::new());
        assert_eq!(
            remaining_pairs,
            MAX_PAIR_COMPARISONS - MAX_STRUCTURAL_PAIR_COMPARISONS
        );
        let incomplete: Vec<&str> = selection
            .by_language
            .iter()
            .filter(|entry| entry.truncated)
            .map(|entry| entry.language.as_str())
            .collect();
        assert_eq!(incomplete, vec!["a"]);
    }

    #[test]
    fn structural_selection_orders_each_ecosystem_by_path_and_line_deterministically() {
        let mut signatures: Vec<SymbolSignature> = (0..16)
            .map(|index| {
                synthetic_signature(
                    &format!("symbol:node_{:02}", 15 - index),
                    &format!("src/file_{index:02}.rs"),
                    u32::try_from(index + 1).expect("line"),
                    &["call|a", "call|b", "call|c"],
                )
            })
            .collect();
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let forward = structural_candidates(&signatures, &mut remaining_pairs, &mut truncated);
        assert_eq!(remaining_pairs, MAX_PAIR_COMPARISONS - 120);
        assert!(truncated);
        assert_eq!(forward.candidates.len(), MAX_CANDIDATES_PER_KIND);
        assert_eq!(forward.by_language.len(), 1);
        let accounting = &forward.by_language[0];
        assert_eq!(accounting.language, "rust");
        assert_eq!(accounting.candidates_available, 120);
        assert_eq!(accounting.candidates_considered, MAX_CANDIDATES_PER_KIND);
        assert!(accounting.truncated);
        let first = &forward.candidates[0];
        let mut first_paths = [first.left.path.as_str(), first.right.path.as_str()];
        first_paths.sort_unstable();
        assert_eq!(first_paths, ["src/file_00.rs", "src/file_01.rs"]);

        signatures.reverse();
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let reversed = structural_candidates(&signatures, &mut remaining_pairs, &mut truncated);
        assert!(truncated);
        assert_eq!(forward.candidates, reversed.candidates);
        assert_eq!(forward.by_language, reversed.by_language);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: dense fixture setup plus per-phase assertions.
    fn dense_single_ecosystem_structural_scan_keeps_component_and_scenario_candidates() {
        use std::fmt::Write as _;
        let mut dense = String::from("function h1() {}\nfunction h2() {}\nfunction h3() {}\n");
        for index in 0..500 {
            let _ = writeln!(dense, "function f{index}() {{ h1(); h2(); h3(); }}");
        }
        let mut feature = String::from("Feature: Dense scenarios\n");
        for index in 0..49 {
            let _ = writeln!(
                feature,
                "  Scenario: aa_{index:02}\n    Given alpha{index:02}x beta{index:02}x\n    Then gamma{index:02}x delta{index:02}x"
            );
        }
        feature.push_str(
            r"  Scenario: zz_shared_a
    Given shared one
    When shared two
    Then shared three
  Scenario: zz_shared_b
    Given shared one
    When shared two
    Then shared three
",
        );
        let files: Vec<(&str, &str)> = vec![
            ("a/pyproject.toml", "[project]\nname = \"a\"\n"),
            ("b/pyproject.toml", "[project]\nname = \"b\"\n"),
            ("x/pyproject.toml", "[project]\nname = \"x\"\n"),
            ("y/pyproject.toml", "[project]\nname = \"y\"\n"),
            ("x/helper.py", "def hx():\n    return 1\n"),
            ("y/helper.py", "def hy():\n    return 2\n"),
            (
                "a/app.py",
                "import x.helper\nimport y.helper\ndef a():\n    return 1\n",
            ),
            (
                "b/app.py",
                "import x.helper\nimport y.helper\ndef b():\n    return 2\n",
            ),
            ("web/dense.ts", dense.as_str()),
            ("specs/dense.feature", feature.as_str()),
        ];
        let report = report_for(&files);
        assert!(report.truncated);
        let structural = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Structural)
            .count();
        assert_eq!(structural, MAX_CANDIDATES_PER_KIND);
        let components = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Component)
            .count();
        assert_eq!(
            components, 1,
            "component candidates starved: {:?}",
            report.candidates
        );
        let scenarios: Vec<&RedundancyCandidate> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Scenario)
            .collect();
        assert_eq!(
            scenarios.len(),
            1,
            "scenario candidates starved: {:?}",
            report.candidates
        );
        assert!(scenarios[0].evidence.step_shingles.len() >= 2);
        let accounting: BTreeMap<&str, &RedundancyLanguageCandidates> = report
            .candidates_by_language
            .iter()
            .map(|entry| (entry.language.as_str(), entry))
            .collect();
        let javascript = accounting
            .get("javascript")
            .expect("javascript candidate accounting");
        assert_eq!(javascript.candidates_considered, MAX_CANDIDATES_PER_KIND);
        assert!(javascript.candidates_available > MAX_CANDIDATES_PER_KIND);
        assert!(javascript.truncated);
        let python = accounting
            .get("python")
            .expect("python candidate accounting");
        assert_eq!(python.candidates_available, 0);
        assert_eq!(python.candidates_considered, 0);
        assert!(!python.truncated);
        assert_eq!(
            report.limits.max_structural_pair_comparisons,
            MAX_STRUCTURAL_PAIR_COMPARISONS
        );
        assert_eq!(
            report.limits.max_component_pair_comparisons,
            MAX_COMPONENT_PAIR_COMPARISONS
        );
        assert_eq!(
            report.limits.max_scenario_pair_comparisons,
            MAX_SCENARIO_PAIR_COMPARISONS
        );
        assert_eq!(report, report_for(&files));
    }

    #[test]
    fn limits_echo_fixed_per_phase_pair_budgets() {
        assert_eq!(
            MAX_STRUCTURAL_PAIR_COMPARISONS
                + MAX_COMPONENT_PAIR_COMPARISONS
                + MAX_SCENARIO_PAIR_COMPARISONS,
            MAX_PAIR_COMPARISONS
        );
        let echoed = limits();
        assert_eq!(echoed.max_pair_comparisons, MAX_PAIR_COMPARISONS);
        assert_eq!(
            echoed.max_structural_pair_comparisons,
            MAX_STRUCTURAL_PAIR_COMPARISONS
        );
        assert_eq!(
            echoed.max_component_pair_comparisons,
            MAX_COMPONENT_PAIR_COMPARISONS
        );
        assert_eq!(
            echoed.max_scenario_pair_comparisons,
            MAX_SCENARIO_PAIR_COMPARISONS
        );
        let report = report_for(&[]);
        assert_eq!(report.limits, echoed);

        let mut legacy = serde_json::to_value(echoed).expect("limits json");
        let object = legacy.as_object_mut().expect("limits object");
        object.remove("max_structural_pair_comparisons");
        object.remove("max_component_pair_comparisons");
        object.remove("max_scenario_pair_comparisons");
        let parsed: RedundancyLimits = serde_json::from_value(legacy).expect("legacy limits");
        assert_eq!(parsed.max_structural_pair_comparisons, 0);
        assert_eq!(parsed.max_component_pair_comparisons, 0);
        assert_eq!(parsed.max_scenario_pair_comparisons, 0);
    }

    #[test]
    fn structural_pair_scan_marks_incomplete_and_charges_only_used_budget() {
        let signatures: Vec<SymbolSignature> = (0..4)
            .map(|index| {
                synthetic_signature(
                    &format!("symbol:n{index}"),
                    &format!("src/f{index}.rs"),
                    u32::try_from(index + 1).expect("line"),
                    &["call|a", "call|b", "call|c"],
                )
            })
            .collect();
        let mut remaining_pairs = 5usize;
        let mut truncated = false;
        let selection = structural_candidates(&signatures, &mut remaining_pairs, &mut truncated);
        assert!(truncated);
        assert_eq!(remaining_pairs, 0);
        assert_eq!(selection.candidates.len(), 5);
        assert_eq!(selection.by_language.len(), 1);
        let accounting = &selection.by_language[0];
        assert_eq!(accounting.candidates_available, 5);
        assert_eq!(accounting.candidates_considered, 5);
        assert!(accounting.truncated);
    }

    #[test]
    fn scenario_phase_caps_pair_scan_at_its_fixed_share() {
        use std::fmt::Write as _;
        let mut feature = String::from("Feature: Many scenarios\n");
        for index in 0..251 {
            let _ = writeln!(
                feature,
                "  Scenario: s{index:03}\n    Given alpha{index:03}x beta{index:03}x\n    Then gamma{index:03}x delta{index:03}x"
            );
        }
        let mut files: BTreeMap<&str, &str> = BTreeMap::new();
        files.insert("specs/many.feature", feature.as_str());
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let candidates = scenario_candidates(&files, &mut remaining_pairs, &mut truncated);
        assert!(truncated);
        assert_eq!(candidates, Vec::<RedundancyCandidate>::new());
        assert_eq!(
            remaining_pairs,
            MAX_PAIR_COMPARISONS - MAX_SCENARIO_PAIR_COMPARISONS
        );
    }

    #[test]
    fn component_phase_charges_pair_budget_and_truncates_when_exhausted() {
        let files: Vec<(&str, &str)> = vec![
            ("a/pyproject.toml", "[project]\nname = \"a\"\n"),
            ("b/pyproject.toml", "[project]\nname = \"b\"\n"),
            ("x/pyproject.toml", "[project]\nname = \"x\"\n"),
            ("y/pyproject.toml", "[project]\nname = \"y\"\n"),
            ("x/helper.py", "def hx():\n    return 1\n"),
            ("y/helper.py", "def hy():\n    return 2\n"),
            (
                "a/app.py",
                "import x.helper\nimport y.helper\ndef a():\n    return 1\n",
            ),
            (
                "b/app.py",
                "import x.helper\nimport y.helper\ndef b():\n    return 2\n",
            ),
        ];
        let tree = tree_of(&files);
        let selected = Scope::default().select(&tree).expect("select");
        let graph_doc = graph::build(&tree, &selected);
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let candidates =
            component_candidates(&graph_doc, &selected, &mut remaining_pairs, &mut truncated);
        assert!(!truncated);
        assert_eq!(candidates.len(), 1);
        assert_eq!(remaining_pairs, MAX_PAIR_COMPARISONS - 1);
        let mut exhausted = 0usize;
        let mut truncated = false;
        let starved = component_candidates(&graph_doc, &selected, &mut exhausted, &mut truncated);
        assert!(truncated);
        assert_eq!(starved, Vec::<RedundancyCandidate>::new());
        assert_eq!(exhausted, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: component-dense fixture setup plus per-phase assertions.
    fn component_dense_fixture_truncates_at_its_share_and_keeps_scenario_candidates() {
        use std::fmt::Write as _;
        // 500 packages each depend only on `common`, so every component pair shares one feature
        // (below the two-feature candidate gate) while C(500, 2) = 124_750 pairs exceed the
        // 31_250 component share. The dense component scan must stop at its share and leave the
        // scenario share intact; without the per-phase cap it would consume the pool and starve
        // the scenario pair at the end of the scenario scan.
        let mut owned: Vec<(String, String)> = vec![
            (
                "common/pyproject.toml".to_owned(),
                "[project]\nname = \"common\"\n".to_owned(),
            ),
            ("common/helper.py".to_owned(), "VALUE = 1\n".to_owned()),
        ];
        for index in 0..MAX_REDUNDANCY_COMPONENTS {
            let package = format!("pkg{index:03}");
            owned.push((
                format!("{package}/pyproject.toml"),
                format!("[project]\nname = \"{package}\"\n"),
            ));
            owned.push((
                format!("{package}/app.py"),
                "import common.helper\n".to_owned(),
            ));
        }
        let mut feature = String::from("Feature: Dense component scenarios\n");
        for index in 0..49 {
            let _ = writeln!(
                feature,
                "  Scenario: aa_{index:02}\n    Given alpha{index:02}x beta{index:02}x\n    Then gamma{index:02}x delta{index:02}x"
            );
        }
        feature.push_str(
            r"  Scenario: zz_shared_a
    Given shared one
    When shared two
    Then shared three
  Scenario: zz_shared_b
    Given shared one
    When shared two
    Then shared three
",
        );
        owned.push(("specs/dense.feature".to_owned(), feature));
        let files: Vec<(&str, &str)> = owned
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();

        let tree = tree_of(&files);
        let selected = Scope::default().select(&tree).expect("select");
        let graph_doc = graph::build(&tree, &selected);
        let mut remaining_pairs = MAX_PAIR_COMPARISONS;
        let mut truncated = false;
        let candidates =
            component_candidates(&graph_doc, &selected, &mut remaining_pairs, &mut truncated);
        assert!(truncated);
        assert_eq!(candidates, Vec::<RedundancyCandidate>::new());
        assert_eq!(
            remaining_pairs,
            MAX_PAIR_COMPARISONS - MAX_COMPONENT_PAIR_COMPARISONS
        );

        let report = report_for(&files);
        assert!(report.truncated);
        assert_eq!(
            report.limits.max_component_pair_comparisons,
            MAX_COMPONENT_PAIR_COMPARISONS
        );
        assert!(
            report
                .candidates
                .iter()
                .all(|candidate| candidate.kind == RedundancyKind::Scenario),
            "unexpected non-scenario candidates: {:?}",
            report.candidates
        );
        let scenarios: Vec<&RedundancyCandidate> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == RedundancyKind::Scenario)
            .collect();
        assert_eq!(
            scenarios.len(),
            1,
            "scenario candidates starved: {:?}",
            report.candidates
        );
        assert!(scenarios[0].evidence.step_shingles.len() >= 2);
    }

    #[test]
    fn scope_filters_are_echoed_and_invalid_globs_are_refused() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "migrations/0001.sql",
                "CREATE TABLE items (id uuid PRIMARY KEY);\n",
            ),
            (
                "src/lib.rs",
                "pub fn h() {}\npub fn one() { h(); let _ = \"items\"; }\npub fn two() { h(); let _ = \"items\"; }\n",
            ),
        ];
        let tree = tree_of(&files);
        let scope = Scope {
            path_prefix: Some("src".to_owned()),
            languages: vec!["rust".to_owned()],
            ..Scope::default()
        };
        let report = document(&tree, &scope).expect("scoped report");
        assert_eq!(report.scope.path_prefix.as_deref(), Some("src"));
        assert_eq!(report.scope.languages, vec!["rust".to_owned()]);
        assert_eq!(report.candidates, Vec::<RedundancyCandidate>::new());
        let bad = Scope {
            include: vec!["[".to_owned()],
            ..Scope::default()
        };
        assert!(document(&tree, &bad).is_err());
    }
}
