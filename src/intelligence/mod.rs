//! Code intelligence over a workspace tree: a deterministic multi-language code graph, graph
//! analyses, programmatic UML / architecture diagrams, an architecture artifact bundle, BDD and
//! caller-anchor traceability, and change impact.
//!
//! Everything here is **pure** over an in-memory [`Tree`]: no database, no network, no process
//! execution. The HTTP routes load a pinned workspace snapshot and call these functions, so the
//! same input tree always yields the same bytes and the same digest — conveyor can pin, diff
//! and prove artifacts over time.
//!
//! Static facts are labelled honestly: edges carry a confidence
//! (`resolved` / `syntactic` / `candidate`), diagrams declare their derivation method, caps set
//! `truncated`, and files whose language has no parser are named in `unsupported`.

pub mod analyses;
pub mod analysis_ext;
pub mod architecture;
pub mod claim_consistency;
pub mod claim_references;
pub mod diagrams;
pub mod gherkin;
pub mod graph;
pub mod impact;
pub mod imports;
pub mod redundancy;
pub mod rules;
pub mod snippet_binding;
pub mod snippet_file;
pub mod snippet_references;
pub mod stats;
pub mod traceability;
pub mod validation;
pub(crate) mod verify_tags;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::symbols::UnsupportedFile;
use crate::workspace::{PathFilter, Tree, sha256_hex};
use crate::workspace_store::FileMeta;

/// Schema identifier of the code graph document.
pub const GRAPH_SCHEMA: &str = "coding.graph/1";
/// Schema identifier of a diagram document.
pub const DIAGRAM_SCHEMA: &str = "coding.diagram/1";
/// Schema identifier of the architecture bundle.
pub const ARCHITECTURE_SCHEMA: &str = "coding.architecture/1";
/// Schema identifier of the traceability document.
pub const TRACEABILITY_SCHEMA: &str = "coding.traceability/1";
/// Schema identifier of the impact document.
pub const IMPACT_SCHEMA: &str = "coding.impact/1";

/// The most files one intelligence request reads.
pub const MAX_INTELLIGENCE_FILES: usize = 2_000;
/// The most bytes one intelligence request reads from source files.
pub const MAX_INTELLIGENCE_BYTES: u64 = 32 * 1024 * 1024;
/// The most nodes one graph holds.
pub const MAX_GRAPH_NODES: usize = 20_000;
/// The most edges one graph holds.
pub const MAX_GRAPH_EDGES: usize = 50_000;
/// The most call targets one symbol may contribute.
const MAX_CALLS_PER_SYMBOL: usize = 200;
/// The most unresolved call candidates one call site expands to.
const MAX_CALL_CANDIDATES: usize = 5;
/// The most steps one Gherkin scenario carries.
const MAX_SCENARIO_STEPS: usize = 100;
/// The longest one text attribute, step or signature kept.
const MAX_TEXT_BYTES: usize = 500;

/// What kind of entity a graph node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    File,
    Module,
    Symbol,
    Test,
    Route,
    Scenario,
    DataEntity,
    Dependency,
}

impl NodeKind {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Module => "module",
            Self::Symbol => "symbol",
            Self::Test => "test",
            Self::Route => "route",
            Self::Scenario => "scenario",
            Self::DataEntity => "data_entity",
            Self::Dependency => "dependency",
        }
    }
}

/// What kind of relation a graph edge is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    Imports,
    Calls,
    Extends,
    Implements,
    Tests,
    Verifies,
    RouteHandler,
    Uses,
}

impl EdgeKind {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Imports => "imports",
            Self::Calls => "calls",
            Self::Extends => "extends",
            Self::Implements => "implements",
            Self::Tests => "tests",
            Self::Verifies => "verifies",
            Self::RouteHandler => "route_handler",
            Self::Uses => "uses",
        }
    }
}

/// How strongly a static edge is established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A name or path resolved uniquely to one target.
    Resolved,
    /// A syntactic reference or importpath resolved by a deterministic rule.
    Syntactic,
    /// Several targets could satisfy the reference; all are linked as candidates.
    Candidate,
}

impl Confidence {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Syntactic => "syntactic",
            Self::Candidate => "candidate",
        }
    }
}

/// One node of the code graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
}

/// One edge of the code graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// A deterministic code graph with its content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Graph {
    pub schema: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub files_parsed: u64,
    pub files_skipped: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<UnsupportedFile>,
    /// Imports whose target could not be resolved deterministically (a non-literal dynamic
    /// import or a possibly-internal import that resolved to no file). A rule over such an
    /// importer is `not_computed`, never `pass`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_issues: Vec<imports::ImportResolutionIssue>,
    pub digest: String,
}

/// Options selecting which workspace files an intelligence request reads.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub path_prefix: Option<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub languages: Vec<String>,
}

/// Result of selecting workspace files for an intelligence request, with cap truth.
#[derive(Debug, Clone)]
pub struct ScopeSelection<'a> {
    /// The selected files, keyed by workspace-relative path.
    pub files: BTreeMap<&'a str, &'a str>,
    /// True when a file-count or byte cap excluded at least one eligible file.
    pub truncated: bool,
    /// Why the selection was truncated, when it was.
    pub reason: Option<String>,
}

/// Running totals of a selection against the file and byte caps. [`Scope::select_reported`] and
/// [`Scope::plan_reads`] share it, so a plan made from metadata stops exactly where the
/// selection over the contents will.
#[derive(Debug, Default)]
struct SelectionCaps {
    files: usize,
    bytes: u64,
    files_truncated: bool,
    bytes_truncated: bool,
}

/// What the caps say about one more eligible file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offer {
    Take,
    /// Over the byte cap; a later, smaller file may still fit.
    Skip,
    /// The file cap is reached; nothing after this file is selected.
    Stop,
}

impl SelectionCaps {
    fn offer(&mut self, bytes: u64) -> Offer {
        if self.files >= MAX_INTELLIGENCE_FILES {
            self.files_truncated = true;
            return Offer::Stop;
        }
        if self.bytes.saturating_add(bytes) > MAX_INTELLIGENCE_BYTES {
            self.bytes_truncated = true;
            return Offer::Skip;
        }
        self.files += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        Offer::Take
    }
}

impl Scope {
    fn wanted_languages(&self) -> BTreeSet<String> {
        self.languages
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect()
    }

    /// The paths whose contents [`Scope::select_reported`] needs, decided from metadata alone.
    ///
    /// `files` must be in path order (byte order, as a [`Tree`] iterates). `not_text` names
    /// files already found not to be text although their metadata does not say so. The result is
    /// the selection itself plus, when a cap is hit, the one file that proves it: with those
    /// contents present and every other file unreadable, the selection and its truncation report
    /// equal those over the full tree.
    ///
    /// # Errors
    ///
    /// A message when a glob or prefix is invalid.
    pub fn plan_reads(
        &self,
        files: &[FileMeta],
        not_text: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, String> {
        let filter = PathFilter::new(self.path_prefix.as_deref(), &self.include, &self.exclude)
            .map_err(|error| error.to_string())?;
        let wanted = self.wanted_languages();
        let mut caps = SelectionCaps::default();
        let mut reads = BTreeSet::new();
        for file in files {
            if file.binary
                || file.is_symlink()
                || not_text.contains(&file.path)
                || !filter.matches(&file.path)
                || (!wanted.is_empty() && !language_matches(&file.path, &wanted))
            {
                continue;
            }
            let overflowed = caps.bytes_truncated;
            match caps.offer(u64::try_from(file.size).unwrap_or(0)) {
                Offer::Take => {
                    reads.insert(file.path.clone());
                }
                Offer::Skip => {
                    if !overflowed {
                        reads.insert(file.path.clone());
                    }
                }
                Offer::Stop => {
                    reads.insert(file.path.clone());
                    break;
                }
            }
        }
        Ok(reads)
    }

    /// Read `tree` into a filtered, size-bounded set of UTF-8 text files.
    ///
    /// # Errors
    ///
    /// A message when a glob or prefix is invalid.
    pub fn select<'a>(&self, tree: &'a Tree) -> Result<BTreeMap<&'a str, &'a str>, String> {
        Ok(self.select_reported(tree)?.files)
    }

    /// Read `tree` like [`Scope::select`], and report whether the file or byte cap excluded
    /// at least one eligible file.
    ///
    /// # Errors
    ///
    /// A message when a glob or prefix is invalid.
    pub fn select_reported<'a>(&self, tree: &'a Tree) -> Result<ScopeSelection<'a>, String> {
        let filter = PathFilter::new(self.path_prefix.as_deref(), &self.include, &self.exclude)
            .map_err(|error| error.to_string())?;
        let wanted = self.wanted_languages();
        let mut selected = BTreeMap::new();
        let mut caps = SelectionCaps::default();
        for (path, file) in tree {
            if file.symlink || !filter.matches(path) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&file.data) else {
                continue;
            };
            if text.as_bytes().contains(&0) {
                continue;
            }
            if !wanted.is_empty() && !language_matches(path, &wanted) {
                continue;
            }
            match caps.offer(u64::try_from(file.data.len()).unwrap_or(u64::MAX)) {
                Offer::Take => {
                    selected.insert(path.as_str(), text);
                }
                Offer::Skip => {}
                Offer::Stop => break,
            }
        }
        let (truncated, reason) = match (caps.files_truncated, caps.bytes_truncated) {
            (false, false) => (false, None),
            (true, false) => (
                true,
                Some(format!(
                    "workspace selection was truncated at the {MAX_INTELLIGENCE_FILES}-file cap; some files were not read"
                )),
            ),
            (false, true) => (
                true,
                Some(format!(
                    "workspace selection was truncated at the {MAX_INTELLIGENCE_BYTES}-byte cap; some files were not read"
                )),
            ),
            (true, true) => (
                true,
                Some(format!(
                    "workspace selection was truncated at the {MAX_INTELLIGENCE_FILES}-file and {MAX_INTELLIGENCE_BYTES}-byte caps; some files were not read"
                )),
            ),
        };
        Ok(ScopeSelection {
            files: selected,
            truncated,
            reason,
        })
    }
}

fn language_matches(path: &str, wanted: &BTreeSet<String>) -> bool {
    let canonical = crate::symbols::language_name(path).to_ascii_lowercase();
    let ext = path
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    if ext == "feature" {
        return wanted.contains("gherkin") || wanted.contains("feature") || wanted.contains("bdd");
    }
    if ext == "sql" {
        return wanted.contains("sql");
    }
    let aliases: &[&str] = match canonical.as_str() {
        "javascript" | "typescript" | "tsx" => &["javascript", "typescript", "tsx", "js", "ts"],
        "c++" => &["c++", "cpp", "cxx", "cc"],
        "c" => &["c"],
        "c#" => &["c#", "csharp", "cs"],
        "python" => &["python", "py"],
        "rust" => &["rust", "rs"],
        "go" => &["go", "golang"],
        "java" => &["java"],
        "gherkin" => &["gherkin", "feature"],
        "sql" => &["sql"],
        _ => &[],
    };
    wanted.contains(&canonical)
        || wanted.contains(&ext)
        || aliases.iter().any(|alias| wanted.contains(*alias))
}

/// Whether `path` ends in `ext` (case-insensitive, extension only).
#[must_use]
pub(crate) fn has_extension(path: &str, ext: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, found)| found.eq_ignore_ascii_case(ext))
}

/// Collapse ASCII whitespace runs into one space and bound the length.
#[must_use]
pub fn collapse(text: &str) -> String {
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate(&joined, MAX_TEXT_BYTES)
}

/// Truncate a string at a character boundary to at most `max` bytes.
#[must_use]
pub fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The lowercase-alphanumeric form used to match `@verify` ids against test names.
#[must_use]
pub fn normalize_id(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Compute the SHA-256 digest of a serialisable document without its `digest` field.
///
/// # Errors
///
/// A message when the value cannot be serialised.
pub fn digest_value<T: Serialize>(value: &T) -> Result<String, String> {
    let bytes = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    Ok(sha256_hex(&bytes))
}

/// Build the graph over the selected files of `tree`.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn build_graph(tree: &Tree, scope: &Scope) -> Result<Graph, String> {
    let selected = scope.select(tree)?;
    Ok(graph::build(tree, &selected))
}

/// The `graph` document: the graph plus optional analyses, exactly as both
/// `POST /api/workspaces/graph` and the `graph` job kind return it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphResponse {
    pub graph: Graph,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyses: Option<analyses::AnalysesReport>,
}

/// Build the graph and the requested analyses for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn graph_document(
    tree: &Tree,
    scope: &Scope,
    kinds: &[analyses::AnalysisKind],
) -> Result<GraphResponse, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let analyses = if kinds.is_empty() {
        None
    } else {
        Some(analyses::analyse(&graph, kinds, &files))
    };
    Ok(GraphResponse { graph, analyses })
}

/// Build the architecture bundle (`coding.architecture/1`) for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn architecture_document(
    tree: &Tree,
    scope: &Scope,
) -> Result<architecture::ArchitectureBundle, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    Ok(architecture::build(&graph, &files))
}

/// Generate the requested diagrams (`coding.diagram/1`) for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn diagram_document(
    tree: &Tree,
    scope: &Scope,
    requests: &[(diagrams::DiagramKind, Vec<diagrams::DiagramFormat>)],
) -> Result<diagrams::DiagramDocument, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    Ok(diagrams::generate(&graph, &files, requests))
}

/// Resolve BDD scenarios and caller anchors (`coding.traceability/1`) for the files `scope`
/// selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn traceability_document(
    tree: &Tree,
    scope: &Scope,
    anchors: &[traceability::AnchorInput],
) -> Result<traceability::TraceabilityReport, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    Ok(traceability::trace(&graph, anchors, &files))
}

/// Compute change impact (`coding.impact/1`) for `changed` paths over the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn impact_document(
    tree: &Tree,
    scope: &Scope,
    changed: &[String],
) -> Result<impact::ImpactReport, String> {
    let selected = scope.select(tree)?;
    let graph = graph::build(tree, &selected);
    Ok(impact::compute(&graph, changed))
}

/// Compute semantic-redundancy candidates (`coding.redundancy/1`) for the files `scope` selects.
///
/// # Errors
///
/// A message when the scope's globs or prefix are invalid.
pub fn redundancy_document(
    tree: &Tree,
    scope: &Scope,
) -> Result<redundancy::RedundancyReport, String> {
    redundancy::document(tree, scope)
}

/// Canonical finalisation: sort nodes and edges, cap them, and seal the digest.
pub(crate) fn seal(mut graph: Graph) -> Graph {
    graph.nodes.sort_by(|a, b| a.id.cmp(&b.id));
    graph.nodes.dedup_by(|a, b| a.id == b.id);
    graph.edges.sort_by(|a, b| {
        (
            a.from.as_str(),
            a.to.as_str(),
            a.kind,
            a.confidence,
            a.path.as_deref(),
            a.line,
        )
            .cmp(&(
                b.from.as_str(),
                b.to.as_str(),
                b.kind,
                b.confidence,
                b.path.as_deref(),
                b.line,
            ))
    });
    graph
        .edges
        .dedup_by(|a, b| a.from == b.from && a.to == b.to && a.kind == b.kind);
    if graph.nodes.len() > MAX_GRAPH_NODES {
        graph.nodes.truncate(MAX_GRAPH_NODES);
        graph.truncated = true;
    }
    if graph.edges.len() > MAX_GRAPH_EDGES {
        graph.edges.truncate(MAX_GRAPH_EDGES);
        graph.truncated = true;
    }
    graph.digest.clear();
    if let Ok(digest) = digest_value(&graph) {
        graph.digest = digest;
    }
    graph
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    pub(crate) fn tree_of(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        tree
    }

    #[test]
    fn scope_filters_by_prefix_and_language() {
        let tree = tree_of(&[
            ("src/lib.rs", "pub fn a() {}\n"),
            ("src/app.py", "def a():\n    pass\n"),
            ("notes.md", "# notes\n"),
        ]);
        let scope = Scope {
            languages: vec!["rust".to_owned()],
            ..Scope::default()
        };
        let selected = scope.select(&tree).expect("select");
        assert_eq!(
            selected.keys().copied().collect::<Vec<_>>(),
            vec!["src/lib.rs"]
        );
    }

    #[test]
    fn normalize_id_strips_separators() {
        assert_eq!(normalize_id("CI1.1"), "ci11");
        assert_eq!(normalize_id("live-2_a"), "live2a");
    }
}
