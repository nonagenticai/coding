//! Project-level composition of workspace code graphs and statistics.
//!
//! A project groups repositories, each stored as an ordinary workspace. This module is pure: it
//! merges already-extracted per-repo graphs into one namespaced graph, derives statistics, and
//! adds a cross-repository edge only when one repository's manifest declares a dependency on a
//! package another repository in the project declares as its own. No similarity or filename
//! guessing creates an edge.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::intelligence::{
    Confidence, EdgeKind, GRAPH_SCHEMA, Graph, GraphEdge, GraphNode, MAX_GRAPH_EDGES, NodeKind,
    seal,
};
use crate::symbols::language_name;
use crate::workspace::Tree;
use crate::workspace_store::FileMeta;

/// Schema id of the combined project graph document.
pub const PROJECT_GRAPH_SCHEMA: &str = "coding.project_graph/1";
/// Schema id of the combined project statistics document.
pub const PROJECT_STATS_SCHEMA: &str = "coding.project_stats/1";
/// Schema id of the per-repo architecture collection.
pub const PROJECT_ARCHITECTURE_SCHEMA: &str = "coding.project_architecture/1";
/// Most repositories one combined request reads.
pub const MAX_PROJECT_REPOS: usize = 32;
/// Most nodes kept in a combined graph.
pub const MAX_PROJECT_NODES: usize = 50_000;

/// One repository's graph input to the combiner.
#[derive(Debug, Clone)]
pub struct RepoGraphInput {
    pub repo: String,
    pub graph: Graph,
}

/// Per-repository status in a combined graph response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRepoStatus {
    pub repo: String,
    pub files_parsed: u64,
    pub files_skipped: u64,
    pub truncated: bool,
    pub digest: String,
}

/// One repository that could not be included, with the reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRepoError {
    pub repo: String,
    pub error: String,
}

/// Combined graph plus what was included and what failed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectGraphDocument {
    pub schema: String,
    pub graph: Graph,
    pub repos: Vec<ProjectRepoStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ProjectRepoError>,
    pub truncated: bool,
}

/// Files and bytes for one language in one repository.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LanguageStat {
    pub files: u64,
    pub bytes: u64,
}

/// One ranked node by degree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DegreeRank {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub repo: String,
    pub degree: u64,
}

/// Statistics for one repository or the whole project.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphStats {
    pub files: u64,
    pub bytes: u64,
    pub languages: BTreeMap<String, LanguageStat>,
    pub nodes: u64,
    pub edges: u64,
    pub nodes_by_kind: BTreeMap<String, u64>,
    pub edges_by_kind: BTreeMap<String, u64>,
    /// Edges divided by `nodes * (nodes - 1)`; zero when fewer than two nodes exist.
    pub density: f64,
    pub top_in_degree: Vec<DegreeRank>,
    pub top_out_degree: Vec<DegreeRank>,
}

/// One repository's statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoStats {
    pub repo: String,
    #[serde(flatten)]
    pub stats: GraphStats,
}

/// Combined statistics document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectStatsDocument {
    pub schema: String,
    pub repos: Vec<RepoStats>,
    pub combined: GraphStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ProjectRepoError>,
    pub truncated: bool,
}

/// Whether [`package_names`] reads the file at `path`.
#[must_use]
pub fn declares_package_name(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "Cargo.toml" | "pyproject.toml" | "package.json" | "go.mod" | "pom.xml"
    ) || base.strip_suffix(".csproj").is_some()
}

/// Own package names declared by a repository's manifests (for cross-repo dependency edges).
#[must_use]
pub fn package_names(tree: &Tree) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (path, file) in tree {
        if file.symlink {
            continue;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        let candidates: Vec<String> = match base {
            "Cargo.toml" => toml_names(text, &["package"]),
            "pyproject.toml" => toml_names(text, &["project", "tool.poetry"]),
            "package.json" => json_name(text).into_iter().collect(),
            "go.mod" => go_module(text).into_iter().collect(),
            "pom.xml" => xml_artifact(text).into_iter().collect(),
            other if other.ends_with(".csproj") => other
                .strip_suffix(".csproj")
                .map_or_else(Vec::new, |stem| vec![stem.to_owned()]),
            _ => Vec::new(),
        };
        for name in candidates {
            let normalized = normalize_package(&name);
            if !normalized.is_empty() {
                names.insert(normalized);
            }
        }
    }
    names
}

fn normalize_package(name: &str) -> String {
    name.trim()
        .trim_matches('"')
        .to_ascii_lowercase()
        .replace('_', "-")
}

fn toml_names(text: &str, sections: &[&str]) -> Vec<String> {
    let mut current = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current.clear();
            current.push_str(trimmed.trim_matches(['[', ']']).trim());
            continue;
        }
        if sections.iter().any(|section| current == *section)
            && let Some(rest) = trimmed.strip_prefix("name")
            && let Some(value) = rest.trim_start().strip_prefix('=')
        {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                out.push(value.to_owned());
                break;
            }
        }
    }
    out
}

fn json_name(text: &str) -> Option<String> {
    let index = text.find("\"name\"")?;
    let rest = &text[index + 6..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' {
        return None;
    }
    let rest = &rest[1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn go_module(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("module ") {
            let name = name.split_whitespace().next()?;
            return Some(name.to_owned());
        }
    }
    None
}

fn xml_artifact(text: &str) -> Option<String> {
    let start = text.find("<artifactId>")? + "<artifactId>".len();
    let end = text[start..].find("</artifactId>")?;
    Some(text[start..start + end].trim().to_owned())
}

/// The node id prefix used for one repository in a combined graph.
#[must_use]
pub fn node_key(repo: &str, id: &str) -> String {
    format!("{repo}:{id}")
}

/// Merge per-repository graphs and add evidence-backed cross-repository dependency edges.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one pass builds nodes, edges and the cross-repo join.
pub fn merge_graphs(
    inputs: &[RepoGraphInput],
    packages: &BTreeMap<String, BTreeSet<String>>,
) -> ProjectGraphDocument {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut statuses = Vec::new();
    let mut unsupported = Vec::new();
    let mut files_parsed = 0u64;
    let mut files_skipped = 0u64;
    let mut truncated = false;
    let mut repo_anchor: BTreeMap<String, String> = BTreeMap::new();

    for input in inputs {
        let repo = input.repo.as_str();
        let graph = &input.graph;
        statuses.push(ProjectRepoStatus {
            repo: repo.to_owned(),
            files_parsed: graph.files_parsed,
            files_skipped: graph.files_skipped,
            truncated: graph.truncated,
            digest: graph.digest.clone(),
        });
        files_parsed = files_parsed.saturating_add(graph.files_parsed);
        files_skipped = files_skipped.saturating_add(graph.files_skipped);
        truncated |= graph.truncated;
        for file in &graph.unsupported {
            unsupported.push(crate::symbols::UnsupportedFile {
                path: format!("{repo}/{}", file.path),
                language: file.language.clone(),
            });
        }
        let mut anchor: Option<(usize, String)> = None;
        for node in &graph.nodes {
            if nodes.len() >= MAX_PROJECT_NODES {
                truncated = true;
                break;
            }
            let mut attrs = node.attrs.clone();
            attrs.insert("repo".to_owned(), repo.to_owned());
            let id = node_key(repo, &node.id);
            if node.kind == NodeKind::Module {
                let depth = node
                    .path
                    .as_deref()
                    .map_or(usize::MAX, |path| path.matches('/').count());
                if anchor.as_ref().is_none_or(|(best, _)| depth < *best) {
                    anchor = Some((depth, id.clone()));
                }
            }
            nodes.push(GraphNode {
                id,
                kind: node.kind,
                name: node.name.clone(),
                qualified: node.qualified.clone(),
                path: node.path.clone(),
                language: node.language.clone(),
                start_line: node.start_line,
                end_line: node.end_line,
                signature: node.signature.clone(),
                attrs,
            });
        }
        if let Some((_, id)) = anchor {
            repo_anchor.insert(repo.to_owned(), id);
        }
        for edge in &graph.edges {
            if edges.len() >= MAX_GRAPH_EDGES {
                truncated = true;
                break;
            }
            edges.push(GraphEdge {
                from: node_key(repo, &edge.from),
                to: node_key(repo, &edge.to),
                kind: edge.kind,
                confidence: edge.confidence,
                path: edge.path.clone(),
                line: edge.line,
            });
        }
    }

    // Cross-repo edges: a manifest dependency in repo A names a package repo B declares as its
    // own. The dependency node is the evidence; the edge targets B's shallowest module.
    let mut cross = BTreeSet::new();
    for input in inputs {
        for node in &input.graph.nodes {
            if node.kind != NodeKind::Dependency {
                continue;
            }
            let wanted = normalize_package(&node.name);
            if wanted.is_empty() {
                continue;
            }
            for (other_repo, names) in packages {
                if other_repo == &input.repo || !names.contains(&wanted) {
                    continue;
                }
                let Some(target) = repo_anchor.get(other_repo) else {
                    continue;
                };
                let from = node_key(&input.repo, &node.id);
                let key = (from.clone(), target.clone());
                if !cross.insert(key) || edges.len() >= MAX_GRAPH_EDGES {
                    if edges.len() >= MAX_GRAPH_EDGES {
                        truncated = true;
                    }
                    continue;
                }
                edges.push(GraphEdge {
                    from,
                    to: target.clone(),
                    kind: EdgeKind::Uses,
                    confidence: Confidence::Syntactic,
                    path: node.path.clone(),
                    line: None,
                });
            }
        }
    }

    let graph = seal(Graph {
        schema: GRAPH_SCHEMA.to_owned(),
        nodes,
        edges,
        files_parsed,
        files_skipped,
        truncated,
        unsupported,
        import_issues: Vec::new(),
        digest: String::new(),
    });
    ProjectGraphDocument {
        schema: PROJECT_GRAPH_SCHEMA.to_owned(),
        graph,
        repos: statuses,
        errors: Vec::new(),
        truncated,
    }
}

/// Derive statistics from one repo's file list and merged graph.
#[must_use]
pub fn stats_for(repo: &str, files: &[FileMeta], graph: &Graph) -> RepoStats {
    let mut stats = graph_stats(graph, Some(repo));
    for file in files {
        if file.is_symlink() {
            continue;
        }
        stats.files += 1;
        let bytes = u64::try_from(file.size).unwrap_or(0);
        stats.bytes = stats.bytes.saturating_add(bytes);
        let language = language_name(&file.path);
        let entry = stats.languages.entry(language).or_default();
        entry.files += 1;
        entry.bytes = entry.bytes.saturating_add(bytes);
    }
    RepoStats {
        repo: repo.to_owned(),
        stats,
    }
}

/// Derive statistics from a graph alone (combined projects sum repo stats separately).
#[must_use]
pub fn graph_stats(graph: &Graph, repo: Option<&str>) -> GraphStats {
    let node_count = u32::try_from(graph.nodes.len()).unwrap_or(u32::MAX);
    let edge_count = u32::try_from(graph.edges.len()).unwrap_or(u32::MAX);
    let mut stats = GraphStats {
        nodes: u64::from(node_count),
        edges: u64::from(edge_count),
        ..GraphStats::default()
    };
    if node_count > 1 {
        let pairs = f64::from(node_count) * f64::from(node_count - 1);
        stats.density = f64::from(edge_count) / pairs;
    }
    for node in &graph.nodes {
        *stats
            .nodes_by_kind
            .entry(node.kind.as_str().to_owned())
            .or_default() += 1;
    }
    for edge in &graph.edges {
        *stats
            .edges_by_kind
            .entry(edge.kind.as_str().to_owned())
            .or_default() += 1;
    }
    let mut incoming: BTreeMap<&str, u64> = BTreeMap::new();
    let mut outgoing: BTreeMap<&str, u64> = BTreeMap::new();
    for edge in &graph.edges {
        *outgoing.entry(edge.from.as_str()).or_default() += 1;
        *incoming.entry(edge.to.as_str()).or_default() += 1;
    }
    let by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    stats.top_in_degree = rank(&incoming, &by_id, repo);
    stats.top_out_degree = rank(&outgoing, &by_id, repo);
    stats
}

fn rank(
    counts: &BTreeMap<&str, u64>,
    nodes: &BTreeMap<&str, &GraphNode>,
    repo: Option<&str>,
) -> Vec<DegreeRank> {
    let mut rows: Vec<DegreeRank> = counts
        .iter()
        .filter_map(|(id, degree)| {
            let node = nodes.get(id)?;
            Some(DegreeRank {
                id: (*id).to_owned(),
                name: node.name.clone(),
                kind: node.kind.as_str().to_owned(),
                repo: repo.map_or_else(
                    || node.attrs.get("repo").cloned().unwrap_or_default(),
                    str::to_owned,
                ),
                degree: *degree,
            })
        })
        .collect();
    rows.sort_by(|a, b| b.degree.cmp(&a.degree).then_with(|| a.id.cmp(&b.id)));
    rows.truncate(10);
    rows
}

/// Combine per-repository stats into one project summary.
#[must_use]
pub fn combine_stats(repos: &[RepoStats], graph: &Graph) -> GraphStats {
    let mut combined = graph_stats(graph, None);
    for repo in repos {
        combined.files = combined.files.saturating_add(repo.stats.files);
        combined.bytes = combined.bytes.saturating_add(repo.stats.bytes);
        for (language, stat) in &repo.stats.languages {
            let entry = combined.languages.entry(language.clone()).or_default();
            entry.files = entry.files.saturating_add(stat.files);
            entry.bytes = entry.bytes.saturating_add(stat.bytes);
        }
    }
    combined
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::{Graph, GraphEdge, GraphNode, NodeKind};
    use std::collections::BTreeMap;

    fn file_node(path: &str, name: &str) -> GraphNode {
        GraphNode {
            id: format!("file:{path}"),
            kind: NodeKind::File,
            name: name.to_owned(),
            qualified: None,
            path: Some(path.to_owned()),
            language: None,
            start_line: None,
            end_line: None,
            signature: None,
            attrs: BTreeMap::new(),
        }
    }

    fn graph(nodes: Vec<GraphNode>, edges: Vec<GraphEdge>) -> Graph {
        Graph {
            schema: GRAPH_SCHEMA.to_owned(),
            nodes,
            edges,
            files_parsed: 1,
            files_skipped: 0,
            truncated: false,
            unsupported: Vec::new(),
            import_issues: Vec::new(),
            digest: String::new(),
        }
    }

    #[test]
    fn merges_namespaced_nodes_and_only_evidence_backed_cross_edges() {
        let dep = GraphNode {
            id: "dependency:cargo:shared-lib".to_owned(),
            kind: NodeKind::Dependency,
            name: "shared-lib".to_owned(),
            qualified: None,
            path: Some("Cargo.toml".to_owned()),
            language: None,
            start_line: None,
            end_line: None,
            signature: None,
            attrs: BTreeMap::new(),
        };
        let module = GraphNode {
            id: "module:".to_owned(),
            kind: NodeKind::Module,
            name: "shared".to_owned(),
            qualified: None,
            path: Some(String::new()),
            language: None,
            start_line: None,
            end_line: None,
            signature: None,
            attrs: BTreeMap::new(),
        };
        let inputs = vec![
            RepoGraphInput {
                repo: "app".to_owned(),
                graph: graph(vec![file_node("src/main.rs", "main.rs"), dep], Vec::new()),
            },
            RepoGraphInput {
                repo: "lib".to_owned(),
                graph: graph(vec![module, file_node("src/lib.rs", "lib.rs")], Vec::new()),
            },
        ];
        let mut packages = BTreeMap::new();
        packages.insert("lib".to_owned(), BTreeSet::from(["shared-lib".to_owned()]));
        packages.insert("app".to_owned(), BTreeSet::from(["app".to_owned()]));
        let merged = merge_graphs(&inputs, &packages);
        assert!(
            merged
                .graph
                .nodes
                .iter()
                .any(|node| node.id == "app:file:src/main.rs")
        );
        assert!(merged.graph.edges.iter().any(|edge| {
            edge.from == "app:dependency:cargo:shared-lib"
                && edge.to == "lib:module:"
                && edge.kind == EdgeKind::Uses
        }));
        // No edge into the repo that does not declare the package.
        assert!(
            !merged
                .graph
                .edges
                .iter()
                .any(|edge| edge.to.starts_with("app:"))
        );
    }

    #[test]
    fn package_names_reads_supported_manifests() {
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml".to_owned(),
            crate::workspace::TreeFile::regular(b"[package]\nname = \"My_App\"\n".to_vec(), false),
        );
        tree.insert(
            "web/package.json".to_owned(),
            crate::workspace::TreeFile::regular(b"{\"name\": \"web-ui\"}".to_vec(), false),
        );
        let names = package_names(&tree);
        assert!(names.contains("my-app"));
        assert!(names.contains("web-ui"));
    }
}
