//! Snippet-as-file comparison for `mode: "file"` snippet validation.
//!
//! Outlines the snippet and the current workspace file at the workspace revision, diffs
//! added/removed/changed symbols (comparing parsed parameter/return tokens, not the 200-byte
//! truncated outline signature), and lists breaking workspace call sites from the code graph's
//! reverse `Calls` edges to removed or signature-changed symbols matched through imports. A
//! dynamic access the graph cannot resolve makes the breaking-site check `unverified`. This
//! module is read-only: it never writes to the workspace and runs no code.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::option_if_let_else,
    clippy::single_match_else,
    clippy::manual_map,
    clippy::match_same_arms
)] // reason: one bounded symbol-diff and reverse-graph pass; splitting hides the call-site matching order.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::symbols::{self, Outline, Symbol};
use crate::workspace::Tree;

use super::snippet_binding;
use super::validation::{ChangedSymbol, SymbolDiff, SymbolSummary, SyntaxIssue, TestExecutionHint};
use super::{Confidence, EdgeKind, GraphEdge, GraphNode, Scope};

/// The most breaking-call-site issues one file-mode report lists.
pub const MAX_BREAKING_SITES: usize = 200;
/// The longest raw signature line echoed in a changed-symbol entry.
const MAX_SIGNATURE_DISPLAY_BYTES: usize = 500;

static DYNAMIC_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:getattr|setattr|delattr)\s*\(\s*[^,\n]+,\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"#,
    )
    .expect("dynamic attribute regex")
});
static DYNAMIC_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:getattr|setattr|delattr|globals|locals|vars|exec|eval|import_module|__import__)\s*\(",
    )
    .expect("dynamic call regex")
});
static DYNAMIC_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:import_module|__import__)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.]*)['"]"#)
        .expect("dynamic import regex")
});

/// The file-mode comparison outcome consumed by the snippet validation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCheckOutcome {
    /// Added, removed and changed symbol diff.
    pub symbol_diff: SymbolDiff,
    /// `computed`, `unverified` or `not_computed` for the symbol diff.
    pub symbol_diff_status: String,
    /// Why the symbol diff abstained, when it did.
    pub symbol_diff_reason: Option<String>,
    /// `computed`, `unverified` or `not_computed` for the breaking-site check.
    pub breaking_status: String,
    /// Why the breaking-site check abstained, when it did.
    pub breaking_reason: Option<String>,
    /// `breaking_call_site` issues (bounded).
    pub issues: Vec<SyntaxIssue>,
    /// Pointer to the `evaluate` job path for running tests.
    pub test_execution: TestExecutionHint,
    /// Whether more breaking sites existed than were listed.
    pub truncated: bool,
    /// Whether the breaking-site check abstained because the workspace selection or graph
    /// was truncated.
    pub breaking_truncated: bool,
}

/// Compare `code` as a proposed replacement for `target_path` in `tree`; read-only.
///
/// # Errors
///
/// A message naming `target_path` when it does not exist at the workspace revision; no
/// symbol diff or breaking-site list is fabricated for an absent file.
pub fn check_file_mode(
    language: &str,
    code: &str,
    tree: &Tree,
    target_path: &str,
) -> Result<FileCheckOutcome, String> {
    if !tree.contains_key(target_path) {
        return Err(format!(
            "target file `{target_path}` does not exist at the workspace revision"
        ));
    }
    let old_unreadable = tree
        .get(target_path)
        .is_some_and(|file| file.symlink || std::str::from_utf8(&file.data).is_err());
    let old_text = tree
        .get(target_path)
        .filter(|file| !file.symlink)
        .and_then(|file| std::str::from_utf8(&file.data).ok())
        .unwrap_or("");
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = code.lines().collect();
    let mut old_outline = Outline::default();
    symbols::parse_file(target_path, old_text, &mut old_outline);
    let mut new_outline = Outline::default();
    symbols::parse_file(target_path, code, &mut new_outline);
    let python_file = snippet_binding::is_python_language(language)
        || symbols::language_name(target_path) == "Python";

    let old_map = outline_map(&old_outline);
    let new_map = outline_map(&new_outline);
    let mut keys: BTreeSet<(String, String)> = BTreeSet::new();
    keys.extend(old_map.keys().cloned());
    keys.extend(new_map.keys().cloned());

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut removed_symbols: Vec<Symbol> = Vec::new();
    let mut signature_changed_symbols: Vec<Symbol> = Vec::new();
    let mut signature_unverified: Vec<String> = Vec::new();
    let mut unchanged: u64 = 0;

    for key in keys {
        let old_list: &[&Symbol] = match old_map.get(&key) {
            Some(list) => list.as_slice(),
            None => &[],
        };
        let new_list: &[&Symbol] = match new_map.get(&key) {
            Some(list) => list.as_slice(),
            None => &[],
        };
        let paired = old_list.len().min(new_list.len());
        for (&old, &new) in old_list.iter().zip(new_list.iter()) {
            if symbol_source(&old_lines, old) == symbol_source(&new_lines, new) {
                unchanged = unchanged.saturating_add(1);
                continue;
            }
            let comparison = compare_signature(&old_lines, old, &new_lines, new, python_file);
            let body_changed =
                body_text(&old_lines, old, python_file) != body_text(&new_lines, new, python_file);
            let signature_changed = comparison == SignatureComparison::Changed;
            if comparison == SignatureComparison::Unchanged && !body_changed {
                unchanged = unchanged.saturating_add(1);
                continue;
            }
            if comparison == SignatureComparison::Unverified {
                signature_unverified.push(qualified_name(old));
            }
            if signature_changed {
                signature_changed_symbols.push((*old).clone());
            }
            let signature_status = match comparison {
                SignatureComparison::Unchanged => "unchanged",
                SignatureComparison::Changed => "changed",
                SignatureComparison::Unverified => "unverified",
            };
            let old_signature = signature_display(&old_lines, old, python_file);
            let new_signature = signature_display(&new_lines, new, python_file);
            changed.push(ChangedSymbol {
                name: old.name.clone(),
                kind: old.kind.clone(),
                parent: old.parent.clone(),
                path: old.path.clone(),
                before_line: old.start_line,
                after_line: new.start_line,
                signature_changed,
                signature_status: signature_status.to_owned(),
                body_changed,
                before_signature: super::truncate(&old_signature, MAX_SIGNATURE_DISPLAY_BYTES),
                after_signature: super::truncate(&new_signature, MAX_SIGNATURE_DISPLAY_BYTES),
            });
        }
        for &old in &old_list[paired..] {
            removed.push(summarize(old));
            removed_symbols.push((*old).clone());
        }
        for &new in &new_list[paired..] {
            added.push(summarize(new));
        }
    }

    let (symbol_diff_status, symbol_diff_reason) = if old_unreadable {
        (
            "unverified".to_owned(),
            Some(format!(
                "current file `{target_path}` could not be read; symbol diff was not verified"
            )),
        )
    } else if signature_unverified.is_empty() {
        ("computed".to_owned(), None)
    } else {
        let reason = signature_unverified.first().map(|name| {
            format!("signature of `{name}` could not be compared as parameter/return tokens")
        });
        ("unverified".to_owned(), reason)
    };
    let symbol_diff = SymbolDiff {
        path: target_path.to_owned(),
        added,
        removed,
        changed,
        unchanged,
    };
    let breaking = breaking_call_sites(
        tree,
        target_path,
        &removed_symbols,
        &signature_changed_symbols,
        &signature_unverified,
        old_unreadable,
    );
    Ok(FileCheckOutcome {
        symbol_diff,
        symbol_diff_status,
        symbol_diff_reason,
        breaking_status: breaking.status,
        breaking_reason: breaking.reason,
        issues: breaking.issues,
        test_execution: test_execution_hint(),
        truncated: breaking.truncated,
        breaking_truncated: breaking.cap_truncated,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Symbol diff
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureComparison {
    Unchanged,
    Changed,
    Unverified,
}

fn compare_signature(
    old_lines: &[&str],
    old: &Symbol,
    new_lines: &[&str],
    new: &Symbol,
    python_file: bool,
) -> SignatureComparison {
    if !python_file {
        return SignatureComparison::Unverified;
    }
    let Some(old_tokens) = symbols::signature_tokens_from_lines(old_lines, old.start_line) else {
        return SignatureComparison::Unverified;
    };
    let Some(new_tokens) = symbols::signature_tokens_from_lines(new_lines, new.start_line) else {
        return SignatureComparison::Unverified;
    };
    if old_tokens.name == new_tokens.name
        && old_tokens.parameters == new_tokens.parameters
        && old_tokens.returns == new_tokens.returns
    {
        SignatureComparison::Unchanged
    } else {
        SignatureComparison::Changed
    }
}

fn signature_display(lines: &[&str], symbol: &Symbol, python_file: bool) -> String {
    if python_file
        && let Some((header, _)) = symbols::python_signature_header(lines, symbol.start_line)
    {
        return header.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    line_at(lines, symbol.start_line).to_owned()
}

fn symbol_source(lines: &[&str], symbol: &Symbol) -> String {
    let start = usize::try_from(symbol.start_line)
        .unwrap_or(1)
        .saturating_sub(1);
    let end = usize::try_from(symbol.end_line).unwrap_or(0);
    if end <= start {
        return line_at(lines, symbol.start_line).to_owned();
    }
    lines
        .get(start..end.min(lines.len()))
        .map_or_else(String::new, |slice| slice.join("\n"))
}

fn outline_map(outline: &Outline) -> BTreeMap<(String, String), Vec<&Symbol>> {
    let mut map: BTreeMap<(String, String), Vec<&Symbol>> = BTreeMap::new();
    for symbol in &outline.symbols {
        let key = (qualified_name(symbol), symbol.kind.clone());
        map.entry(key).or_default().push(symbol);
    }
    for list in map.values_mut() {
        list.sort_by_key(|symbol| symbol.start_line);
    }
    map
}

fn qualified_name(symbol: &Symbol) -> String {
    match symbol.parent.as_deref() {
        Some(parent) => {
            let name = symbol.name.as_str();
            format!("{parent}.{name}")
        }
        None => symbol.name.clone(),
    }
}

fn summarize(symbol: &Symbol) -> SymbolSummary {
    SymbolSummary {
        name: symbol.name.clone(),
        kind: symbol.kind.clone(),
        parent: symbol.parent.clone(),
        path: symbol.path.clone(),
        start_line: symbol.start_line,
        signature: symbol.signature.clone(),
    }
}

fn line_at<'a>(lines: &[&'a str], line: u32) -> &'a str {
    let index = usize::try_from(line).unwrap_or(1).saturating_sub(1);
    lines.get(index).copied().unwrap_or("")
}

fn body_text(lines: &[&str], symbol: &Symbol, python_file: bool) -> String {
    let header_end = if python_file {
        symbols::python_signature_end_line(lines, symbol.start_line).unwrap_or(symbol.start_line)
    } else {
        symbol.start_line
    };
    let start = usize::try_from(header_end).unwrap_or(0);
    let end = usize::try_from(symbol.end_line).unwrap_or(0);
    if end <= start {
        return line_at(lines, symbol.start_line).to_owned();
    }
    lines
        .get(start..end.min(lines.len()))
        .map_or_else(String::new, |slice| slice.join("\n"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Breaking call sites
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BreakingSite {
    path: String,
    line: u32,
    symbol: String,
    reason: &'static str,
    confidence: Confidence,
}

struct BreakingOutcome {
    status: String,
    reason: Option<String>,
    issues: Vec<SyntaxIssue>,
    truncated: bool,
    cap_truncated: bool,
}

fn breaking_call_sites(
    tree: &Tree,
    target_path: &str,
    removed_symbols: &[Symbol],
    signature_changed_symbols: &[Symbol],
    signature_unverified: &[String],
    old_unreadable: bool,
) -> BreakingOutcome {
    let selection = match Scope::default().select_reported(tree) {
        Ok(selection) => selection,
        Err(_) => {
            return BreakingOutcome {
                status: "not_computed".to_owned(),
                reason: Some("workspace selection failed".to_owned()),
                issues: Vec::new(),
                truncated: false,
                cap_truncated: false,
            };
        }
    };
    let selection_truncated = selection.truncated;
    let selection_reason = selection.reason;
    let selected = selection.files;
    let graph = super::graph::build(tree, &selected);
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut import_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut import_edges: BTreeMap<(String, String), (Option<u32>, Confidence)> = BTreeMap::new();
    let mut reverse_calls: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Imports => {
                if let (Some(from), Some(to)) = (
                    nodes_by_id.get(edge.from.as_str()),
                    nodes_by_id.get(edge.to.as_str()),
                ) && let (Some(from_path), Some(to_path)) =
                    (from.path.as_deref(), to.path.as_deref())
                {
                    let pair = (from_path.to_owned(), to_path.to_owned());
                    import_pairs.insert(pair.clone());
                    import_edges
                        .entry(pair)
                        .or_insert((edge.line, edge.confidence));
                }
            }
            EdgeKind::Calls => {
                reverse_calls
                    .entry(edge.to.as_str())
                    .or_default()
                    .push(edge);
            }
            _ => {}
        }
    }

    let mut breaking_symbols: Vec<(&Symbol, &'static str)> = Vec::new();
    for symbol in removed_symbols {
        breaking_symbols.push((symbol, "removed"));
    }
    for symbol in signature_changed_symbols {
        breaking_symbols.push((symbol, "signature_changed"));
    }
    let mut sites: BTreeSet<BreakingSite> = BTreeSet::new();
    let mut call_site_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut python_cache: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(symbol, reason) in &breaking_symbols {
        for node in &graph.nodes {
            if node.path.as_deref() != Some(target_path)
                || node.name.as_str() != symbol.name.as_str()
            {
                continue;
            }
            if node.attrs.get("symbol_kind").map(String::as_str) != Some(symbol.kind.as_str()) {
                continue;
            }
            if node.attrs.get("parent").map(String::as_str) != symbol.parent.as_deref() {
                continue;
            }
            let Some(edges) = reverse_calls.get(node.id.as_str()) else {
                continue;
            };
            for edge in edges {
                let caller_node = nodes_by_id.get(edge.from.as_str()).copied();
                let caller_path = caller_node
                    .and_then(|node| node.path.as_deref())
                    .or(edge.path.as_deref());
                let Some(caller_path) = caller_path else {
                    continue;
                };
                if !imports_target(
                    tree,
                    &mut python_cache,
                    &import_pairs,
                    caller_path,
                    target_path,
                ) {
                    continue;
                }
                let line = edge
                    .line
                    .or_else(|| caller_node.and_then(|node| node.start_line))
                    .unwrap_or(1);
                call_site_pairs.insert((caller_path.to_owned(), symbol.name.clone()));
                sites.insert(BreakingSite {
                    path: caller_path.to_owned(),
                    line,
                    symbol: symbol.name.clone(),
                    reason,
                    confidence: edge.confidence,
                });
            }
        }
    }

    // An importer that names a removed symbol explicitly breaks at the import line even when
    // the graph found no call edge for it.
    for removed in removed_symbols {
        for (&path, &text) in &selected {
            if symbols::language_name(path) != "Python" {
                continue;
            }
            if !imports_target(tree, &mut python_cache, &import_pairs, path, target_path) {
                continue;
            }
            let analysis = snippet_binding::analyze_python_imports(text, Some(tree), Some(path));
            for check in &analysis.imports {
                let files = snippet_binding::python_import_check_files(
                    tree,
                    path,
                    &check.module,
                    check.name.as_deref(),
                );
                if !files.contains(target_path) {
                    continue;
                }
                let imports_removed = match check.name.as_deref() {
                    Some("*") => true,
                    Some(name) => name == removed.name.as_str(),
                    None => false,
                };
                if !imports_removed {
                    continue;
                }
                if call_site_pairs.contains(&(path.to_owned(), removed.name.clone())) {
                    continue;
                }
                let confidence = import_edges
                    .get(&(path.to_owned(), target_path.to_owned()))
                    .map_or(Confidence::Syntactic, |&(_, confidence)| confidence);
                sites.insert(BreakingSite {
                    path: path.to_owned(),
                    line: check.line,
                    symbol: removed.name.clone(),
                    reason: "removed",
                    confidence,
                });
            }
        }
    }

    let mut sensitive: BTreeSet<&str> = BTreeSet::new();
    for symbol in removed_symbols {
        sensitive.insert(symbol.name.as_str());
    }
    for symbol in signature_changed_symbols {
        sensitive.insert(symbol.name.as_str());
    }
    let mut dynamic_reason: Option<String> = None;
    if !sensitive.is_empty() {
        for (&path, &text) in &selected {
            if symbols::language_name(path) != "Python" {
                continue;
            }
            for captures in DYNAMIC_ATTR_RE.captures_iter(text) {
                let Some(name) = captures.get(1).map(|matched| matched.as_str()) else {
                    continue;
                };
                if sensitive.contains(&name) {
                    dynamic_reason = Some(format!(
                        "dynamic access to `{name}` in `{path}` cannot be resolved by the graph"
                    ));
                    break;
                }
            }
            if dynamic_reason.is_some() {
                break;
            }
            for captures in DYNAMIC_IMPORT_RE.captures_iter(text) {
                let Some(module) = captures.get(1).map(|matched| matched.as_str()) else {
                    continue;
                };
                if snippet_binding::python_module_file(tree, module).as_deref() == Some(target_path)
                {
                    dynamic_reason = Some(format!(
                        "dynamic import of the target module in `{path}` cannot be resolved by the graph"
                    ));
                    break;
                }
            }
            if dynamic_reason.is_some() {
                break;
            }
            let imports = imports_target(tree, &mut python_cache, &import_pairs, path, target_path);
            if imports && (DYNAMIC_CALL_RE.is_match(text) || text.contains("__getattr__")) {
                dynamic_reason = Some(format!(
                    "dynamic attribute access in `{path}` that imports the target cannot be resolved by the graph"
                ));
                break;
            }
        }
    }

    let (status, reason) = if let Some(reason) = dynamic_reason {
        ("unverified".to_owned(), Some(reason))
    } else if old_unreadable {
        (
            "unverified".to_owned(),
            Some(
                "current file could not be read; breaking call sites were not verified".to_owned(),
            ),
        )
    } else if let Some(name) = signature_unverified.first() {
        (
            "unverified".to_owned(),
            Some(format!(
                "signature of `{name}` could not be compared; its call sites were not verified"
            )),
        )
    } else if let Some(reason) = selection_reason {
        ("unverified".to_owned(), Some(reason))
    } else if graph.truncated {
        (
            "unverified".to_owned(),
            Some("workspace code graph was truncated; call sites may be missing".to_owned()),
        )
    } else {
        ("computed".to_owned(), None)
    };

    let mut issues = Vec::new();
    let mut truncated = false;
    for site in sites {
        if issues.len() >= MAX_BREAKING_SITES {
            truncated = true;
            break;
        }
        let symbol = site.symbol.as_str();
        let message = if site.reason == "removed" {
            format!("breaking call site: `{symbol}` was removed")
        } else {
            format!("breaking call site: `{symbol}` changed signature")
        };
        issues.push(SyntaxIssue {
            kind: "error".to_owned(),
            node_kind: "breaking_call_site".to_owned(),
            line: site.line,
            column: 1,
            end_line: site.line,
            end_column: 1,
            message,
            rule: Some("breaking_call_site".to_owned()),
            severity: Some("error".to_owned()),
            path: Some(site.path.clone()),
            name: Some(site.symbol.clone()),
            reference_kind: None,
            module: None,
            suggestion: None,
            suggestions: Vec::new(),
            symbol: Some(site.symbol.clone()),
            reason: Some(site.reason.to_owned()),
            confidence: Some(site.confidence.as_str().to_owned()),
        });
    }
    BreakingOutcome {
        status,
        reason,
        issues,
        truncated,
        cap_truncated: selection_truncated || graph.truncated,
    }
}

fn python_imports_of<'a>(
    tree: &Tree,
    cache: &'a mut BTreeMap<String, BTreeSet<String>>,
    path: &str,
) -> &'a BTreeSet<String> {
    cache.entry(path.to_owned()).or_insert_with(|| {
        tree.get(path)
            .and_then(|file| std::str::from_utf8(&file.data).ok())
            .map_or_else(BTreeSet::new, |text| {
                snippet_binding::python_import_files(tree, path, text)
            })
    })
}

fn imports_target(
    tree: &Tree,
    cache: &mut BTreeMap<String, BTreeSet<String>>,
    import_pairs: &BTreeSet<(String, String)>,
    caller_path: &str,
    target_path: &str,
) -> bool {
    if caller_path == target_path {
        return true;
    }
    if import_pairs.contains(&(caller_path.to_owned(), target_path.to_owned())) {
        return true;
    }
    if symbols::language_name(caller_path) == "Python" {
        return python_imports_of(tree, cache, caller_path).contains(target_path);
    }
    false
}

fn test_execution_hint() -> TestExecutionHint {
    TestExecutionHint {
        job_kind: "evaluate".to_owned(),
        route: "/api/jobs".to_owned(),
        changes: "evaluate.changes".to_owned(),
        kind: "test".to_owned(),
        note: "snippet validation is read-only and runs no tests; submit a JobKind::Evaluate job \
               with evaluate.changes (the replacement file plus any test-file edit) and \
               evaluate.kind: \"test\" to run tests"
            .to_owned(),
    }
}
