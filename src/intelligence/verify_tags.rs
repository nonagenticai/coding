//! Finds the `@verify` ids that test sources carry and the test each one belongs to.
//!
//! Only comments, docstrings, markers, test titles and tag options carry a tag. They are found
//! as syntax nodes, so a feature text in a string literal is data and names no scenario.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Language, Node, Parser};

use super::gherkin::VerifyTag;
use super::{Confidence, GraphNode, NodeKind, truncate};
use crate::symbols;

/// The most tags read from one file.
const MAX_TAGS_PER_FILE: usize = 10_000;
/// The most ids one `A-01..99` range stands for.
const MAX_RANGE: u32 = 100;
/// The most tests one tag on a whole file links to.
const MAX_FILE_TESTS: usize = 20;
/// How many lines above a function are searched for its test attribute.
const MAX_ATTRIBUTE_LINES: usize = 40;
/// How deep a call such as `test.describe.each(table)(...)` is followed to its first name.
const MAX_CALLEE_DEPTH: usize = 8;

/// Where a tag stands, which decides the test it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// On the file: a `//!` comment or a module docstring.
    File,
    /// In a comment before the first code: on the test right below it, or else on the file.
    Header,
    /// In a comment or decorator: on the test right below it, or else on the one around it.
    Above,
    /// In a title, docstring or option: on the test around it, or else on the file.
    Inside,
}

#[derive(Debug, Clone)]
pub(super) struct PlacedTag {
    pub(super) tag: VerifyTag,
    place: Place,
    /// The last line of the comment or decorator the tag stands in.
    end_line: u32,
}

/// A JavaScript or TypeScript test or suite, which is a call and not a named function.
#[derive(Debug, Clone)]
struct TestCall {
    title: String,
    start_line: u32,
    end_line: u32,
}

/// The tags and test calls of one file.
#[derive(Debug, Default)]
pub(super) struct Scan {
    pub(super) tags: Vec<PlacedTag>,
    calls: Vec<TestCall>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Rust,
    Python,
    Script,
}

fn language(path: &str) -> Option<(Family, Language)> {
    let extension = symbols::file_extension(path)?;
    Some(match extension.as_str() {
        "rs" => (Family::Rust, Language::new(tree_sitter_rust::LANGUAGE)),
        "py" => (Family::Python, Language::new(tree_sitter_python::LANGUAGE)),
        "js" | "jsx" | "mjs" | "cjs" => (
            Family::Script,
            Language::new(tree_sitter_javascript::LANGUAGE),
        ),
        "ts" | "mts" | "cts" => (
            Family::Script,
            Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        ),
        "tsx" => (
            Family::Script,
            Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        ),
        _ => return None,
    })
}

/// Read the tags of one file. A file without any is not parsed.
pub(super) fn scan(path: &str, text: &str) -> Scan {
    let mut scan = Scan::default();
    if !text.contains("@verify=") && !text.contains("mark.verify") {
        return scan;
    }
    let Some((family, language)) = language(path) else {
        return scan;
    };
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return scan;
    }
    let Some(tree) = parser.parse(text, None) else {
        return scan;
    };
    let mut walker = Walker {
        source: text,
        family,
        code_start: first_code(tree.root_node(), family),
        decorator_end: 0,
        decorator_line: 0,
        scan: &mut scan,
    };
    // A cursor, because the depth of untrusted source is not bounded.
    let mut cursor = tree.walk();
    'tree: loop {
        walker.enter(cursor.node());
        if walker.scan.tags.len() >= MAX_TAGS_PER_FILE {
            break;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'tree;
            }
        }
    }
    scan
}

fn is_comment(node: Node<'_>) -> bool {
    matches!(node.kind(), "comment" | "line_comment" | "block_comment")
}

/// The first named child that is not a comment.
fn first_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor);
    children.find(|child| !is_comment(*child))
}

/// The offset of the first code of a file, after its leading comments and docstring.
fn first_code(root: Node<'_>, family: Family) -> usize {
    let mut cursor = root.walk();
    let mut children = root.named_children(&mut cursor);
    children
        .find(|child| {
            !(is_comment(*child) || (family == Family::Python && docstring(*child).is_some()))
        })
        .map_or(usize::MAX, |child| child.start_byte())
}

/// The string of a statement that is only a string.
fn docstring(statement: Node<'_>) -> Option<Node<'_>> {
    (statement.kind() == "expression_statement")
        .then(|| statement.named_child(0))
        .flatten()
        .filter(|value| value.kind() == "string")
}

/// The strings in an argument or option value, also inside a list.
fn strings(value: Node<'_>) -> Vec<Node<'_>> {
    match value.kind() {
        "string" | "template_string" => vec![value],
        "array" | "list" | "tuple" => {
            let mut cursor = value.walk();
            value
                .named_children(&mut cursor)
                .filter(|item| matches!(item.kind(), "string" | "template_string"))
                .collect()
        }
        "keyword_argument" => value
            .child_by_field_name("value")
            .filter(|inner| inner.kind() != "keyword_argument")
            .map_or_default(strings),
        _ => Vec::new(),
    }
}

fn line_of(node: Node<'_>) -> u32 {
    line_number(node.start_position().row)
}

/// The last line with text of a node; a Rust doc comment ends at the start of the next line.
fn last_line(node: Node<'_>) -> u32 {
    let (start, end) = (node.start_position(), node.end_position());
    if end.column == 0 && end.row > start.row {
        line_number(end.row - 1)
    } else {
        line_number(end.row)
    }
}

fn line_number(index: usize) -> u32 {
    u32::try_from(index)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

struct Walker<'s> {
    source: &'s str,
    family: Family,
    code_start: usize,
    /// The end of the last decorator entered.
    decorator_end: usize,
    decorator_line: u32,
    scan: &'s mut Scan,
}

impl<'s> Walker<'s> {
    fn text(&self, node: Node<'_>) -> &'s str {
        self.source.get(node.byte_range()).unwrap_or("")
    }

    fn enter(&mut self, node: Node<'_>) {
        match (self.family, node.kind()) {
            (_, "comment" | "line_comment" | "block_comment") => self.comment(node),
            (Family::Python, "module" | "block") => {
                if let Some(text) = first_child(node).and_then(docstring) {
                    let place = if node.kind() == "module" {
                        Place::File
                    } else {
                        Place::Inside
                    };
                    self.tags_in(text, place);
                }
            }
            (Family::Python, "decorator") => {
                self.decorator_end = node.end_byte();
                self.decorator_line = last_line(node);
            }
            (Family::Python, "call") => self.marker(node),
            (Family::Script, "call_expression") => self.test_call(node),
            _ => {}
        }
    }

    fn comment(&mut self, node: Node<'_>) {
        let text = self.text(node);
        let place = if self.family == Family::Rust
            && (text.starts_with("//!") || text.starts_with("/*!"))
        {
            Place::File
        } else if node.start_byte() < self.code_start {
            Place::Header
        } else {
            Place::Above
        };
        self.tags_in(node, place);
    }

    /// `pytest.mark.verify("A-1")`, or a tag in the text of another marker. Values that a marker
    /// passes to the test, and the reasons of skips, are not tags.
    fn marker(&mut self, call: Node<'_>) {
        let function = call
            .child_by_field_name("function")
            .map_or("", |function| self.text(function));
        let Some((head, name)) = function.rsplit_once('.') else {
            return;
        };
        if head.rsplit('.').next() != Some("mark")
            || matches!(
                name,
                "parametrize" | "skip" | "skipif" | "usefixtures" | "filterwarnings"
            )
        {
            return;
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return;
        };
        let place = if call.start_byte() < self.decorator_end {
            Place::Above
        } else {
            Place::Inside
        };
        let mut cursor = arguments.walk();
        for value in arguments.named_children(&mut cursor).flat_map(strings) {
            let id = self
                .text(value)
                .trim_matches(['"', '\''])
                .trim_start_matches("@verify=");
            if name == "verify" && ID.is_match(id) {
                self.push(id, line_of(value), last_line(value), place);
            } else {
                self.tags_in(value, place);
            }
        }
    }

    /// `test("@verify=A-1 ...", { tag: "@verify=A-2" }, ...)` and the same on a suite.
    fn test_call(&mut self, call: Node<'_>) {
        let Some(function) = call.child_by_field_name("function") else {
            return;
        };
        let is_step = function
            .child_by_field_name("property")
            .is_some_and(|property| self.text(property) == "step");
        if is_step || !self.is_test_function(function) {
            return;
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = arguments.walk();
        let mut values = arguments
            .named_children(&mut cursor)
            .filter(|value| !is_comment(*value));
        let Some(title) = values
            .next()
            .filter(|value| matches!(value.kind(), "string" | "template_string"))
        else {
            return;
        };
        self.scan.calls.push(TestCall {
            title: self
                .text(title)
                .trim_matches(['"', '\'', '`'])
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            start_line: line_of(call),
            end_line: line_number(call.end_position().row),
        });
        self.tags_in(title, Place::Inside);
        let Some(options) = values.next().filter(|value| value.kind() == "object") else {
            return;
        };
        let mut cursor = options.walk();
        for pair in options.named_children(&mut cursor) {
            let key = pair
                .child_by_field_name("key")
                .map_or("", |key| self.text(key).trim_matches(['"', '\'']));
            if matches!(key, "tag" | "tags")
                && let Some(value) = pair.child_by_field_name("value")
            {
                for tag in strings(value) {
                    self.tags_in(tag, Place::Inside);
                }
            }
        }
    }

    fn is_test_function(&self, function: Node<'_>) -> bool {
        let mut current = function;
        for _ in 0..MAX_CALLEE_DEPTH {
            let inner = match current.kind() {
                "identifier" => {
                    return matches!(
                        self.text(current),
                        "test"
                            | "it"
                            | "describe"
                            | "suite"
                            | "context"
                            | "xtest"
                            | "xit"
                            | "xdescribe"
                            | "fit"
                            | "fdescribe"
                    );
                }
                "member_expression" => current.child_by_field_name("object"),
                "call_expression" => current.child_by_field_name("function"),
                _ => None,
            };
            let Some(inner) = inner else {
                return false;
            };
            current = inner;
        }
        false
    }

    fn tags_in(&mut self, node: Node<'_>, place: Place) {
        let (first_line, end_line) = (line_of(node), last_line(node));
        for (index, line) in self.text(node).lines().enumerate() {
            if line.contains("@verify=") {
                let number = first_line.saturating_add(line_number(index) - 1);
                for id in ids_in(line) {
                    self.push(&id, number, end_line, place);
                }
            }
        }
    }

    fn push(&mut self, id: &str, line: u32, end_line: u32, place: Place) {
        if self.scan.tags.len() < MAX_TAGS_PER_FILE {
            let in_decorator = self.family == Family::Python && place == Place::Above;
            let end_line = if in_decorator {
                end_line.max(self.decorator_line)
            } else {
                end_line
            };
            self.scan.tags.push(PlacedTag {
                tag: VerifyTag {
                    id: id.to_owned(),
                    line,
                },
                place,
                end_line,
            });
        }
    }
}

// ── Ids ─────────────────────────────────────────────────────────────────────────────────────

static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@verify=([A-Za-z0-9_][A-Za-z0-9_.:-]*)").expect("verify tag regex")
});
static ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]*$").expect("verify id regex"));
/// The end of a range whose start was read: `` A.1`..`A.4 ``.
static RANGE_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^`?\.\.`?([A-Za-z0-9_][A-Za-z0-9_.:-]*)").expect("verify range regex")
});
/// The next id of `A.1 / A.2`.
static NEXT_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^`?[ \t]*/[ \t]*`?([A-Za-z0-9_][A-Za-z0-9_.:-]*)").expect("verify list regex")
});

/// The ids tagged in one line, with ranges and `/` lists written out.
fn ids_in(line: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for capture in TAG.captures_iter(line) {
        let (Some(tag), Some(id)) = (capture.get(0), capture.get(1)) else {
            continue;
        };
        let rest = &line[tag.end()..];
        // `svc-*`, `<id>` and `A-${n}` are patterns, not ids.
        if rest.starts_with(['*', '<', '{', '$', '(']) {
            continue;
        }
        let mut rest = rest;
        if let Some((start, end)) = id.as_str().split_once("..") {
            push_range(&mut ids, start, end);
        } else if let Some(end) = RANGE_END.captures(rest).and_then(|end| end.get(1)) {
            push_range(&mut ids, id.as_str(), end.as_str());
        } else {
            push_id(&mut ids, id.as_str());
        }
        while let Some(next) = NEXT_ID.captures(rest).and_then(|next| next.get(1)) {
            let same_series = !letters(id.as_str()).is_empty()
                && letters(next.as_str()) == letters(id.as_str())
                && next.as_str().bytes().any(|byte| byte.is_ascii_digit());
            if !same_series {
                break;
            }
            push_id(&mut ids, next.as_str());
            rest = &rest[next.end()..];
        }
    }
    ids
}

fn push_id(ids: &mut Vec<String>, id: &str) {
    let id = trim_id(id);
    if !id.is_empty() {
        ids.push(id.to_owned());
    }
}

/// `id` without the punctuation of the sentence around it.
fn trim_id(id: &str) -> &str {
    id.trim_matches(['.', ':', '-'])
}

fn letters(id: &str) -> &str {
    let end = id
        .find(|ch: char| !ch.is_ascii_alphabetic())
        .unwrap_or(id.len());
    &id[..end]
}

/// `A-01..04` and `A-01..A-04` stand for four ids; the ends of any other range for themselves.
fn push_range(ids: &mut Vec<String>, start: &str, end: &str) {
    let (start, end) = (trim_id(start), trim_id(end));
    let prefix = start.trim_end_matches(|ch: char| ch.is_ascii_digit());
    let digits = &start[prefix.len()..];
    let last = end.strip_prefix(prefix).unwrap_or(end);
    if let (Ok(first), Ok(last)) = (digits.parse::<u32>(), last.parse::<u32>())
        && first <= last
        && last - first < MAX_RANGE
    {
        let width = digits.len();
        ids.extend((first..=last).map(|number| format!("{prefix}{number:0width$}")));
        return;
    }
    push_id(ids, start);
    if !letters(end).is_empty() && letters(end) == letters(start) {
        push_id(ids, end);
    }
}

// ── Links ───────────────────────────────────────────────────────────────────────────────────

/// A test that carries an id.
#[derive(Debug, Clone)]
pub(super) struct Carrier {
    pub(super) node_id: String,
    pub(super) confidence: Confidence,
    /// The node of a JavaScript or TypeScript test, which the symbol outline does not have.
    pub(super) node: Option<GraphNode>,
}

struct Span {
    carrier: Carrier,
    start_line: u32,
    end_line: u32,
    /// Whether the span is a test by its form, not only by the file it stands in.
    is_test: bool,
}

/// The tests that carry each of the `wanted` ids. `nodes` are the symbols and tests known so far.
pub(super) fn carriers<'n>(
    wanted: &BTreeSet<&str>,
    selected: &BTreeMap<&str, &str>,
    nodes: impl Iterator<Item = &'n GraphNode>,
) -> BTreeMap<String, Vec<Carrier>> {
    let mut found: BTreeMap<String, Vec<Carrier>> = BTreeMap::new();
    if wanted.is_empty() {
        return found;
    }
    let mut by_path: BTreeMap<&str, Vec<&GraphNode>> = BTreeMap::new();
    for node in nodes.filter(|node| matches!(node.kind, NodeKind::Symbol | NodeKind::Test)) {
        if let Some(path) = node.path.as_deref() {
            by_path.entry(path).or_default().push(node);
        }
    }
    for (path, text) in selected {
        let mut scan = scan(path, text);
        scan.tags
            .retain(|placed| wanted.contains(placed.tag.id.as_str()));
        if scan.tags.is_empty() {
            continue;
        }
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let known = by_path.get(path).map_or_default(Vec::as_slice);
        let spans = spans(path, &lines, known, &scan.calls);
        let ranges: Vec<(u32, u32)> = spans
            .iter()
            .map(|span| (span.start_line, span.end_line))
            .collect();
        for placed in &scan.tags {
            let linked = found.entry(placed.tag.id.clone()).or_default();
            for carrier in resolve(placed, &lines, &spans, &ranges) {
                if !linked.iter().any(|known| known.node_id == carrier.node_id) {
                    linked.push(carrier);
                }
            }
        }
    }
    found
}

/// The tests of one file, in source order.
fn spans(path: &str, lines: &[&str], nodes: &[&GraphNode], calls: &[TestCall]) -> Vec<Span> {
    let is_rust = symbols::file_extension(path).as_deref() == Some("rs");
    let mut spans = Vec::new();
    for node in nodes {
        let (Some(start_line), Some(end_line)) = (node.start_line, node.end_line) else {
            continue;
        };
        if node
            .attrs
            .get("symbol_kind")
            .is_some_and(|kind| kind == "mod")
        {
            continue;
        }
        let is_test = if is_rust {
            has_test_attribute(lines, start_line)
        } else {
            node.name.to_ascii_lowercase().starts_with("test")
        };
        if node.kind == NodeKind::Test || (is_rust && is_test) {
            spans.push(Span {
                carrier: Carrier {
                    node_id: node.id.clone(),
                    confidence: Confidence::Syntactic,
                    node: None,
                },
                start_line,
                end_line,
                is_test,
            });
        }
    }
    let mut titles: BTreeMap<&str, usize> = BTreeMap::new();
    for call in calls {
        let count = titles.entry(call.title.as_str()).or_default();
        *count += 1;
        let title = truncate(&call.title, 200);
        let node_id = if *count == 1 {
            format!("test:{path}#{title}:call")
        } else {
            format!("test:{path}#{title}:call#{count}")
        };
        spans.push(Span {
            carrier: Carrier {
                node_id: node_id.clone(),
                confidence: Confidence::Syntactic,
                node: Some(GraphNode {
                    id: node_id,
                    kind: NodeKind::Test,
                    name: title.clone(),
                    qualified: Some(title),
                    path: Some(path.to_owned()),
                    language: Some(symbols::language_name(path)),
                    start_line: Some(call.start_line),
                    end_line: Some(call.end_line),
                    signature: None,
                    attrs: BTreeMap::from([("symbol_kind".to_owned(), "call".to_owned())]),
                }),
            },
            start_line: call.start_line,
            end_line: call.end_line,
            is_test: true,
        });
    }
    spans.sort_by(|a, b| {
        (a.start_line, a.end_line, &a.carrier.node_id).cmp(&(
            b.start_line,
            b.end_line,
            &b.carrier.node_id,
        ))
    });
    spans
}

/// The test each tag of a file belongs to, as an index into `tests`: the sorted start and end
/// lines of its tests. A tag on the whole file or on a suite belongs to no single test.
pub(crate) fn owners(path: &str, text: &str, tests: &[(u32, u32)]) -> Vec<(String, usize)> {
    let tags = scan(path, text).tags;
    if tags.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    tags.into_iter()
        .filter_map(|placed| {
            let test = owner(&placed, &lines, tests)?;
            Some((placed.tag.id, test))
        })
        .collect()
}

/// The one test a tag belongs to, as an index into the sorted `tests`.
fn owner(placed: &PlacedTag, lines: &[&str], tests: &[(u32, u32)]) -> Option<usize> {
    let line = placed.tag.line;
    let below = || {
        let next = tests.partition_point(|(start, _)| *start <= placed.end_line);
        tests
            .get(next)
            .filter(|(start, _)| only_comments_between(lines, placed.end_line, *start))
            .map(|_| next)
    };
    let around = || {
        tests
            .iter()
            .enumerate()
            .filter(|(_, (start, end))| *start <= line && line <= *end)
            .min_by_key(|(_, (start, end))| end - start)
            .map(|(index, _)| index)
    };
    match placed.place {
        Place::File => None,
        Place::Header => below(),
        Place::Above => below().or_else(around),
        Place::Inside => around(),
    }
}

fn resolve(
    placed: &PlacedTag,
    lines: &[&str],
    spans: &[Span],
    ranges: &[(u32, u32)],
) -> Vec<Carrier> {
    if let Some(span) = owner(placed, lines, ranges).and_then(|index| spans.get(index)) {
        return vec![span.carrier.clone()];
    }
    if placed.place == Place::Above {
        return Vec::new();
    }
    // A tag on the file: every test in it could be the one.
    let any_test = spans.iter().any(|span| span.is_test);
    spans
        .iter()
        .filter(|span| span.is_test || !any_test)
        .take(MAX_FILE_TESTS)
        .map(|span| Carrier {
            confidence: Confidence::Candidate,
            ..span.carrier.clone()
        })
        .collect()
}

/// Whether only comments, attributes and decorators stand between two 1-based lines.
fn only_comments_between(lines: &[&str], after: u32, before: u32) -> bool {
    let start = usize::try_from(after).unwrap_or(usize::MAX);
    let end = usize::try_from(before.saturating_sub(1)).unwrap_or(usize::MAX);
    let mut depth = 0_i64;
    lines.get(start..end).is_some_and(|between| {
        between.iter().all(|line| {
            if depth > 0 || line.starts_with("#[") || line.starts_with('@') {
                // An attribute or decorator may continue on the next lines.
                depth += line.chars().fold(0, |depth, ch| match ch {
                    '(' | '[' => depth + 1,
                    ')' | ']' => depth - 1,
                    _ => depth,
                });
                return true;
            }
            line.is_empty()
                || ["//", "/*", "*", "#"]
                    .iter()
                    .any(|start| line.starts_with(start))
        })
    })
}

/// Whether the Rust function on `start_line` has `#[test]`, `#[tokio::test(...)]` or the like.
fn has_test_attribute(lines: &[&str], start_line: u32) -> bool {
    let end = usize::try_from(start_line)
        .unwrap_or(usize::MAX)
        .min(lines.len());
    let mut inside = false;
    for (distance, line) in lines[..end]
        .iter()
        .rev()
        .take(MAX_ATTRIBUTE_LINES)
        .enumerate()
    {
        if let Some(attribute) = line.strip_prefix("#[") {
            let name = attribute
                .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':'))
                .next()
                .unwrap_or("");
            let name = name.rsplit("::").next().unwrap_or(name);
            if matches!(name, "test" | "rstest" | "test_case") {
                return true;
            }
            inside = false;
        } else if distance == 0 || inside || line.starts_with("//") {
            // The function itself, a continued attribute, or a comment.
        } else if line.ends_with(")]") {
            inside = true;
        } else {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::gherkin::verify_tags;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{EdgeKind, Graph, Scope, build_graph, traceability};

    fn tags(path: &str, text: &str) -> Vec<(String, u32)> {
        verify_tags(path, text)
            .into_iter()
            .map(|tag| (tag.id, tag.line))
            .collect()
    }

    fn owned(expected: &[(&str, u32)]) -> Vec<(String, u32)> {
        expected
            .iter()
            .map(|(id, line)| ((*id).to_owned(), *line))
            .collect()
    }

    #[test]
    fn rust_comments_carry_tags_and_strings_do_not() {
        let text = r##"//! @verify=MOD-1
// @verify=A.1
/// `@verify=A.2`: a sentence, @verify=A.3.
/* one
   @verify=A.4 */
#[test]
fn a() {
    let feature = "Feature: x\n  @verify=NO.1\n  Scenario: y";
    let raw = r#"
  @verify=NO.2
"#;
    check!(feature, "@verify=NO.3", /* @verify=A.5 */ raw);
}
"##;
        assert_eq!(
            tags("tests/a.rs", text),
            owned(&[
                ("MOD-1", 1),
                ("A.1", 2),
                ("A.2", 3),
                ("A.3", 3),
                ("A.4", 5),
                ("A.5", 12),
            ])
        );
        assert_eq!(tags("notes.txt", "// @verify=A.1"), Vec::new());
    }

    #[test]
    fn python_docstrings_comments_and_markers_carry_tags() {
        let text = r#""""Module.

@verify=M.1 - the module
"""
import pytest

pytestmark = pytest.mark.verify("M.2")

# @verify=P.1
@pytest.mark.verify("P.2", "P.3")
@pytest.mark.scenario("@verify=P.4")
@pytest.mark.parametrize("text", ["@verify=NO.1"])
def test_a(text):
    """@verify=P.5 works"""
    data = """
    @verify=NO.2
    """
    assert "@verify=NO.3" in data


class TestB:
    """@verify=P.6"""
"#;
        assert_eq!(
            tags("tests/test_a.py", text),
            owned(&[
                ("M.1", 3),
                ("M.2", 7),
                ("P.1", 9),
                ("P.2", 10),
                ("P.3", 10),
                ("P.4", 11),
                ("P.5", 14),
                ("P.6", 22),
            ])
        );
    }

    #[test]
    fn script_titles_tag_options_and_comments_carry_tags() {
        let text = r#"// @verify=J.1
test("@verify=J.2 opens", { tag: ["@slow", "@verify=J.3"] }, async () => {
  const text = "@verify=NO.1";
  await test.step("@verify=NO.2", async () => {});
  render("@verify=NO.3", { tag: "@verify=NO.4" });
});
test.describe(`@verify=J.4 suite`, () => {
  it.each([["@verify=NO.5"]])('@verify=J.5 %s', { tags: '@verify=J.6' }, () => {});
  test(`@verify=NO-${name}`, () => {});
});
"#;
        for path in ["e2e/a.spec.ts", "e2e/a.spec.tsx", "e2e/a.spec.js"] {
            assert_eq!(
                tags(path, text),
                owned(&[
                    ("J.1", 1),
                    ("J.2", 2),
                    ("J.3", 2),
                    ("J.4", 7),
                    ("J.5", 8),
                    ("J.6", 8),
                ]),
                "{path}"
            );
        }
    }

    #[test]
    fn ranges_and_lists_name_every_id() {
        assert_eq!(
            ids_in("(#1, `@verify=U14-01..03`)."),
            ["U14-01", "U14-02", "U14-03"]
        );
        assert_eq!(ids_in("`@verify=B.9`..`B.11`"), ["B.9", "B.10", "B.11"]);
        assert_eq!(ids_in("@verify=S.1..S.2 done"), ["S.1", "S.2"]);
        assert_eq!(ids_in("@verify=S.1..T.2"), ["S.1"]);
        assert_eq!(ids_in("@verify=S.1..99999"), ["S.1"]);
        assert_eq!(
            ids_in("@verify=R.1 / R.2/R.3 / other"),
            ["R.1", "R.2", "R.3"]
        );
        assert_eq!(ids_in("@verify=R.1 / @verify=Q.4 - text"), ["R.1", "Q.4"]);
        assert_eq!(ids_in("@verify=snake_case_id: why"), ["snake_case_id"]);
        assert_eq!(
            ids_in("`@verify=svc-*`, @verify=<id>, @verify={id}"),
            [""; 0]
        );
    }

    fn verified_by(graph: &Graph, scenario: &str) -> Vec<(String, Confidence)> {
        let from = graph
            .nodes
            .iter()
            .find(|node| node.kind == NodeKind::Scenario && node.name == scenario)
            .map(|node| node.id.as_str())
            .expect("scenario node");
        graph
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Verifies && edge.from == from)
            .map(|edge| (edge.to.clone(), edge.confidence))
            .collect()
    }

    #[test]
    fn scenarios_link_to_the_tests_that_carry_their_id() {
        let files: Vec<(&'static str, &'static str)> = vec![
            (
                "specs/a.feature",
                "Feature: a\n  @verify=ZQ.1\n  Scenario: rust\n    Then b\n  @verify=ZQ.2\n  Scenario: inline\n    Then b\n  @verify=ZQ.3\n  Scenario: python\n    Then b\n  @verify=ZQ.4\n  Scenario: script\n    Then b\n  @verify=ZQ.5\n  Scenario: whole file\n    Then b\n  @verify=ZQ.6\n  Scenario: only in data\n    Then b\n  @verify=ZQ.7\n  Scenario: by name\n    Then b\n",
            ),
            (
                "tests/orders.rs",
                "/// @verify=ZQ.1\n/// More about it.\n#[tokio::test(\n    flavor = \"multi_thread\"\n)]\nasync fn stores() {\n    let text = \"@verify=ZQ.6\";\n}\n\n#[test]\nfn other() {}\n",
            ),
            (
                "src/lib.rs",
                "/// @verify=ZQ.2\npub fn production() {}\n\n#[cfg(test)]\nmod tests {\n    // @verify=ZQ.2\n    #[test]\n    fn adds() {}\n}\n",
            ),
            (
                "tests/check_orders.py",
                "import os\n\ndef test_first():\n    \"\"\"@verify=ZQ.3\"\"\"\n\ndef test_zq7():\n    pass\n",
            ),
            (
                "web/orders.spec.ts",
                "import { test } from \"x\";\n\ntest(\"@verify=ZQ.4 opens\", () => {});\ntest(\"closes\", () => {});\n",
            ),
            (
                "tests/whole.rs",
                "//! @verify=ZQ.5\n\nfn helper() {}\n\n#[test]\nfn one() {}\n\n#[test]\nfn two() {}\n",
            ),
        ];
        let tree = tree_of(&files);
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        let direct = |id: &str| vec![(id.to_owned(), Confidence::Syntactic)];
        assert_eq!(
            verified_by(&graph, "rust"),
            direct("test:tests/orders.rs#stores:function")
        );
        let inline = verified_by(&graph, "inline");
        assert_eq!(inline.len(), 1, "{inline:?}");
        assert!(inline[0].0.contains("adds"), "{inline:?}");
        assert_eq!(
            verified_by(&graph, "python"),
            direct("test:tests/check_orders.py#test_first:function")
        );
        assert_eq!(
            verified_by(&graph, "script"),
            direct("test:web/orders.spec.ts#@verify=ZQ.4 opens:call")
        );
        assert_eq!(
            verified_by(&graph, "whole file"),
            [
                (
                    "test:tests/whole.rs#one:function".to_owned(),
                    Confidence::Candidate
                ),
                (
                    "test:tests/whole.rs#two:function".to_owned(),
                    Confidence::Candidate
                ),
            ]
        );
        assert_eq!(verified_by(&graph, "only in data"), Vec::new());
        assert_eq!(
            verified_by(&graph, "by name"),
            direct("test:tests/check_orders.py#test_zq7:function")
        );

        let selected = files.into_iter().collect::<BTreeMap<_, _>>();
        let report = traceability::trace(&graph, &[], &selected);
        assert_eq!(report.counts.scenarios_without_test, 1);
        let inline = report
            .scenarios
            .iter()
            .find(|view| view.name == "inline")
            .expect("inline scenario");
        assert_eq!(inline.status, "mapped");
        assert!(
            inline.symbols.iter().any(|name| name == "src/lib.rs::adds"),
            "{:?}",
            inline.symbols
        );
    }
}
