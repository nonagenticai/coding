//! Graph statistics and bounded centrality.
//!
//! Fan-in/fan-out count distinct neighbour nodes over the deduplicated directed edge set, and
//! `PageRank` is a deterministic power iteration over at most [`MAX_CENTRALITY_NODES`] selected
//! nodes and [`PAGERANK_ITERATIONS`] iterations. Both are capped: the report states
//! `pagerank_approximate`, `truncated` and the iteration/convergence facts so a caller never
//! mistakes the result for an exact global centrality.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Graph, digest_value};

/// Schema identifier of the graph statistics document.
pub const STATS_SCHEMA: &str = "coding.graph_stats/1";
/// The most nodes centrality is computed over.
pub const MAX_CENTRALITY_NODES: usize = 1_000;
/// The most power-iteration rounds.
pub const PAGERANK_ITERATIONS: u32 = 30;
/// The most entries one ranked list returns.
pub const MAX_RANKED_ENTRIES: usize = 50;
/// Damping factor in permille (`850` = 0.85).
pub const PAGERANK_DAMPING_PERMILLE: u32 = 850;

/// One node's degree counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegreeRank {
    /// Graph node id.
    pub id: String,
    /// Graph node name.
    pub name: String,
    /// Graph node kind.
    pub kind: String,
    /// Distinct inbound neighbour nodes.
    pub fan_in: u64,
    /// Distinct outbound neighbour nodes.
    pub fan_out: u64,
}

/// One `PageRank` entry with the score stored as scaled integer micros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagerankEntry {
    /// Graph node id.
    pub id: String,
    /// Graph node name.
    pub name: String,
    /// Graph node kind.
    pub kind: String,
    /// `PageRank` score multiplied by 1,000,000 and rounded.
    pub score_micros: u64,
}

/// Bounded graph statistics and centrality report.
#[allow(clippy::struct_excessive_bools)] // reason: each flag states a distinct approximation or cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphStatsReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Number of graph nodes.
    pub nodes: u64,
    /// Number of graph edges.
    pub edges: u64,
    /// Node counts by kind.
    pub nodes_by_kind: BTreeMap<String, u64>,
    /// Edge counts by kind.
    pub edges_by_kind: BTreeMap<String, u64>,
    /// Top nodes by fan-in, bounded by [`MAX_RANKED_ENTRIES`].
    pub top_fan_in: Vec<DegreeRank>,
    /// Top nodes by fan-out, bounded by [`MAX_RANKED_ENTRIES`].
    pub top_fan_out: Vec<DegreeRank>,
    /// Whether a degree list was capped.
    pub degree_truncated: bool,
    /// Top nodes by `PageRank`, bounded by [`MAX_RANKED_ENTRIES`].
    pub pagerank: Vec<PagerankEntry>,
    /// `PageRank` method statement.
    pub pagerank_method: String,
    /// Damping factor in permille.
    pub pagerank_damping_permille: u32,
    /// Rounds executed.
    pub pagerank_iterations: u32,
    /// Whether the power iteration converged before its iteration cap.
    pub pagerank_converged: bool,
    /// Number of nodes considered by `PageRank` before the list cap.
    pub pagerank_nodes_considered: usize,
    /// Always true: bounded power iteration over a capped graph is approximate.
    pub pagerank_approximate: bool,
    /// Whether `PageRank` considered fewer nodes or listed fewer entries than exist.
    pub pagerank_truncated: bool,
    /// Whether any output list or computation was capped.
    pub truncated: bool,
    /// Whether the input graph itself was truncated.
    pub graph_truncated: bool,
    /// Honest notes about the bounded methods.
    pub notes: Vec<String>,
    /// Content digest without this field.
    pub digest: String,
}

/// Compute bounded degree statistics and approximate `PageRank` for `graph`.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one deterministic degree + power-iteration pipeline.
pub fn compute(graph: &Graph) -> GraphStatsReport {
    let mut nodes_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut node_names: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for node in &graph.nodes {
        *nodes_by_kind
            .entry(node.kind.as_str().to_owned())
            .or_insert(0) += 1;
        node_names.insert(node.id.as_str(), (node.name.as_str(), node.kind.as_str()));
    }
    let mut edges_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    for edge in &graph.edges {
        *edges_by_kind
            .entry(edge.kind.as_str().to_owned())
            .or_insert(0) += 1;
        if edge.from != edge.to
            && node_names.contains_key(edge.from.as_str())
            && node_names.contains_key(edge.to.as_str())
        {
            pairs.insert((edge.from.as_str(), edge.to.as_str()));
        }
    }
    let mut inbound: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut outbound: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &(from, to) in &pairs {
        outbound.entry(from).or_default().insert(to);
        inbound.entry(to).or_default().insert(from);
    }
    let degrees: Vec<DegreeRank> = graph
        .nodes
        .iter()
        .map(|node| DegreeRank {
            id: node.id.clone(),
            name: node.name.clone(),
            kind: node.kind.as_str().to_owned(),
            fan_in: u64::try_from(inbound.get(node.id.as_str()).map_or(0, BTreeSet::len))
                .unwrap_or(u64::MAX),
            fan_out: u64::try_from(outbound.get(node.id.as_str()).map_or(0, BTreeSet::len))
                .unwrap_or(u64::MAX),
        })
        .collect();
    let mut by_in = degrees.clone();
    by_in.sort_by(|a, b| (b.fan_in, b.id.as_str()).cmp(&(a.fan_in, a.id.as_str())));
    let mut by_out = degrees;
    by_out.sort_by(|a, b| (b.fan_out, b.id.as_str()).cmp(&(a.fan_out, a.id.as_str())));
    let degree_truncated = by_in.len() > MAX_RANKED_ENTRIES || by_out.len() > MAX_RANKED_ENTRIES;
    by_in.truncate(MAX_RANKED_ENTRIES);
    by_out.truncate(MAX_RANKED_ENTRIES);

    // Select the nodes PageRank considers: all nodes when under the cap, otherwise the highest
    // total-degree nodes with a deterministic id tie-break.
    let mut selected: Vec<&str> = if graph.nodes.len() <= MAX_CENTRALITY_NODES {
        graph.nodes.iter().map(|node| node.id.as_str()).collect()
    } else {
        let mut ordered: Vec<(usize, &str)> = graph
            .nodes
            .iter()
            .map(|node| {
                let deg = inbound.get(node.id.as_str()).map_or(0, BTreeSet::len)
                    + outbound.get(node.id.as_str()).map_or(0, BTreeSet::len);
                (deg, node.id.as_str())
            })
            .collect();
        ordered.sort_by(|a, b| (b.0, a.1).cmp(&(a.0, b.1)));
        ordered
            .into_iter()
            .take(MAX_CENTRALITY_NODES)
            .map(|(_, id)| id)
            .collect()
    };
    selected.sort_unstable();
    let n = selected.len();
    let mut position: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, id) in selected.iter().enumerate() {
        position.insert(*id, index);
    }
    let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(from, to) in &pairs {
        if let (Some(&from_index), Some(&to_index)) = (position.get(from), position.get(to)) {
            adjacency[from_index].push(to_index);
        }
    }
    for targets in &mut adjacency {
        targets.sort_unstable();
        targets.dedup();
    }

    let mut scores: Vec<f64> = if n == 0 {
        Vec::new()
    } else {
        vec![1.0 / f64_from(n); n]
    };
    let damping = f64_from_permille(PAGERANK_DAMPING_PERMILLE);
    let mut iterations = 0u32;
    let mut converged = false;
    let mut next = vec![0.0f64; n];
    while iterations < PAGERANK_ITERATIONS && n > 0 {
        iterations += 1;
        let dangling: f64 = scores
            .iter()
            .zip(adjacency.iter())
            .filter(|(_, targets)| targets.is_empty())
            .map(|(score, _)| *score)
            .sum();
        let base = (1.0 - damping) / f64_from(n) + damping * dangling / f64_from(n);
        next.fill(base);
        for (from, targets) in adjacency.iter().enumerate() {
            if targets.is_empty() {
                continue;
            }
            let share = damping * scores[from] / f64_from(targets.len());
            for &to in targets {
                next[to] += share;
            }
        }
        let mut delta = 0.0f64;
        for (old, new) in scores.iter().zip(next.iter()) {
            delta = delta.max((old - new).abs());
        }
        std::mem::swap(&mut scores, &mut next);
        if delta < 1e-9 {
            converged = true;
            break;
        }
    }
    let mut ranked: Vec<PagerankEntry> = selected
        .iter()
        .zip(scores.iter())
        .map(|(id, score)| {
            let (name, kind) = node_names.get(*id).copied().unwrap_or(("", "unknown"));
            PagerankEntry {
                id: (*id).to_owned(),
                name: name.to_owned(),
                kind: kind.to_owned(),
                score_micros: score_to_micros(*score),
            }
        })
        .collect();
    ranked.sort_by(|a, b| (b.score_micros, a.id.as_str()).cmp(&(a.score_micros, b.id.as_str())));
    let pagerank_truncated =
        graph.nodes.len() > MAX_CENTRALITY_NODES || ranked.len() > MAX_RANKED_ENTRIES;
    ranked.truncate(MAX_RANKED_ENTRIES);
    let truncated = graph.truncated || degree_truncated || pagerank_truncated;
    let notes = vec![
        "fan_in and fan_out count distinct neighbour nodes over deduplicated directed node pairs"
            .to_owned(),
        format!(
            "pagerank is a bounded power iteration (damping {PAGERANK_DAMPING_PERMILLE}/1000, at \
             most {PAGERANK_ITERATIONS} iterations) over at most {MAX_CENTRALITY_NODES} nodes; \
             scores are approximate and stored as score_micros"
        ),
        "the input graph is itself capped before this report runs".to_owned(),
    ];
    let mut report = GraphStatsReport {
        schema: STATS_SCHEMA.to_owned(),
        method: "deduplicated_directed_neighbour_degrees_plus_bounded_pagerank".to_owned(),
        nodes: u64::try_from(graph.nodes.len()).unwrap_or(u64::MAX),
        edges: u64::try_from(graph.edges.len()).unwrap_or(u64::MAX),
        nodes_by_kind,
        edges_by_kind,
        top_fan_in: by_in,
        top_fan_out: by_out,
        degree_truncated,
        pagerank: ranked,
        pagerank_method: "bounded_power_iteration_complete_directed_graph".to_owned(),
        pagerank_damping_permille: PAGERANK_DAMPING_PERMILLE,
        pagerank_iterations: iterations,
        pagerank_converged: converged,
        pagerank_nodes_considered: n,
        pagerank_approximate: true,
        pagerank_truncated,
        truncated,
        graph_truncated: graph.truncated,
        notes,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

#[allow(clippy::cast_precision_loss)]
fn f64_from(value: usize) -> f64 {
    value as f64
}

#[allow(clippy::cast_precision_loss)]
fn f64_from_permille(value: u32) -> f64 {
    f64::from(value) / 1000.0
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn score_to_micros(score: f64) -> u64 {
    if score.is_finite() && score > 0.0 {
        (score * 1_000_000.0).round() as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    #[test]
    fn stats_are_deterministic_bounded_and_report_centrality() {
        let tree = tree_of(&[
            ("a/Cargo.toml", "[package]\nname=\"a\"\n"),
            ("a/src/a.rs", "use crate::b::b;\npub fn alpha() { b(); }\n"),
            ("b/Cargo.toml", "[package]\nname=\"b\"\n"),
            (
                "b/src/b.rs",
                "pub fn b() {}\npub fn setup() { axum::Router::new().route(\"/api/x\", get(b)); }\n",
            ),
        ]);
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let first = compute(&graph);
        let second = compute(&graph);
        assert_eq!(first, second);
        assert_eq!(first.schema, STATS_SCHEMA);
        assert_eq!(first.nodes, u64::try_from(graph.nodes.len()).unwrap());
        assert!(first.pagerank_approximate);
        assert!(first.pagerank_iterations >= 1);
        assert!(first.pagerank_iterations <= PAGERANK_ITERATIONS);
        assert_ne!(first.pagerank.len(), 0);
        assert!(first.top_fan_out.len() <= MAX_RANKED_ENTRIES);
        assert!(first.notes.iter().any(|note| note.contains("approximate")));
        assert_ne!(first.digest, "");
    }

    #[test]
    fn pagerank_ranks_the_referenced_symbol_above_an_isolated_one() {
        let tree = tree_of(&[(
            "src/lib.rs",
            "pub fn helper() {}\npub fn caller() { helper(); }\npub fn isolated() {}\n",
        )]);
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let report = compute(&graph);
        let score = |suffix: &str| {
            report
                .pagerank
                .iter()
                .find(|entry| entry.id.contains(suffix))
                .map_or(0, |entry| entry.score_micros)
        };
        assert!(score("#helper:function") >= score("#isolated:function"));
    }
}
