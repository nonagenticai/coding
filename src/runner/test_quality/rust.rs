//! Rust tests: the built-in harness, tokio, sqlx, rstest and proptest.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::lexer::{Syntax, blank, equality_sides, matching, split_args};
use super::{
    Assertion, Checks, FileScan, Helper, Kind, Own, OwnNames, TestCase, TestLang, belongs_to,
    children, compact, directory, field_text, helper_from, looks_asserting, node_end_line,
    node_start_line, node_text, parse, path_stem, resolve_beside, row_line, same_operand, visit,
};

static NESTED_CHECK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\w*assert\w*|panic|unreachable)!").expect("nested check"));
static NESTED_UNWRAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.(?:unwrap|expect)(?:_err)?\s*\(").expect("nested unwrap"));
static PROPTEST_FN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bfn\s+(\w+)\s*\(").expect("proptest function"));
/// A call that only checks a trait bound at compile time: `assert_send::<Foo>()`.
static BOUND_CHECK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^_*(?:assert|is|require|check|needs|takes)_").expect("bound"));
static OWN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^&?(?:include_str!\((?P<include>.+)\)|(?:std::)?(?:fs::)?read_to_string\((?P<read>.+?)\)(?:\.unwrap\(\)|\.expect\("[^"]*"\)|\?))$"#,
    )
    .expect("own text")
});
static CONTAINS_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r##"^(?P<text>\w+|include_str!\([^()]*\))\.contains\((?:r?#*"[^"]*"#*|'.')\)$"##)
        .expect("contains literal")
});

const FUNCTIONS: &[&str] = &["function_item", "closure_expression", "async_block"];
const TEST_ATTRIBUTES: &[&str] = &["test", "rstest", "test_case", "wasm_bindgen_test"];

struct Context<'a> {
    path: &'a str,
    source: &'a str,
    module_names: OwnNames,
}

pub(super) fn scan(path: &str, source: &str, root: Node<'_>, scan: &mut FileScan) {
    let mut module_names = OwnNames::default();
    visit(root, &mut |node| {
        track_name(node, path, source, &mut module_names);
        node.kind() != "function_item"
    });
    let context = Context {
        path,
        source,
        module_names,
    };
    visit(root, &mut |node| {
        match node.kind() {
            "attribute_item" => {
                if let Some(conditional) = ignores(attribute(node, source)) {
                    scan.skip(node_start_line(node), source, conditional);
                }
            }
            "mod_item" if node.child_by_field_name("body").is_none() => {
                module(node, &context, scan);
            }
            "use_declaration" => used(node, &context, scan),
            "function_item" => function(node, &context, scan),
            "macro_definition" => {
                scan.helpers.push(Helper {
                    name: format!("{}!", field_text(node, source, "name")),
                    checks: token_checks(node, source),
                });
            }
            "macro_invocation" if macro_name(node, source) == "proptest" => {
                proptest(node, &context, scan);
            }
            _ => {}
        }
        true
    });
}

/// `mod name;`: the file beside this one or in this module's own directory, or the one that
/// `#[path = "..."]` names.
fn module(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let clause = node_text(node, context.source);
    let name = field_text(node, context.source, "name");
    let named = node
        .prev_named_sibling()
        .filter(|previous| previous.kind() == "attribute_item")
        .map(|previous| attribute(previous, context.source))
        .filter(|inner| attribute_name(inner) == "path")
        .and_then(|inner| inner.split('"').nth(1))
        .and_then(|literal| resolve_beside(context.path, literal));
    if let Some(file) = named {
        scan.import(path_stem(&file).to_owned(), true, "*");
        return;
    }
    for parent in [directory(context.path), path_stem(context.path)] {
        let stem = format!("{parent}/{name}");
        scan.import(stem.trim_start_matches('/').to_owned(), true, clause);
    }
}

/// `use a::b::c`: any leading part of the path may be a file of this repository.
fn used(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let clause = node_text(node, context.source);
    let argument = compact(field_text(node, context.source, "argument"));
    let head = argument.split('{').next().unwrap_or("");
    let mut segments: Vec<&str> = head
        .split("::")
        .filter(|segment| !segment.is_empty() && *segment != "*")
        .collect();
    match segments.first() {
        None | Some(&("std" | "core" | "alloc")) => return,
        Some(&"super") => {
            scan.import(directory(context.path).to_owned(), true, clause);
            segments.retain(|segment| *segment != "super");
        }
        // The name of a crate is not part of a path in it.
        Some(_) if segments.len() > 1 => {
            segments.remove(0);
        }
        Some(_) => {}
    }
    for end in 1..=segments.len() {
        scan.import(segments[..end].join("/"), false, clause);
    }
}

/// The text between the brackets of `#[...]`.
fn attribute<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    let text = node_text(node, source).trim();
    let inner = text.strip_prefix("#[").unwrap_or(text);
    inner.strip_suffix(']').unwrap_or(inner).trim()
}

fn attribute_name(inner: &str) -> &str {
    let head = inner
        .split(['(', '=', ' ', '\t', '\n'])
        .next()
        .unwrap_or("");
    head.rsplit("::").next().unwrap_or(head).trim()
}

/// Whether an attribute ignores the test: `Some(false)` always, `Some(true)` only on a condition,
/// as in `cfg_attr(condition, ignore)`.
fn ignores(inner: &str) -> Option<bool> {
    match attribute_name(inner) {
        "ignore" => Some(false),
        "cfg_attr" => {
            let blanked = blank(inner, Syntax::Rust);
            let open = blanked.find('(')?;
            let end = matching(&blanked, open).unwrap_or(blanked.len());
            split_args(&inner[open + 1..end], &blanked[open + 1..end])
                .iter()
                .skip(1)
                .any(|argument| attribute_name(argument) == "ignore")
                .then_some(true)
        }
        _ => None,
    }
}

fn function(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let source = context.source;
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let name = field_text(node, source, "name").to_owned();
    let mut checks = checks(node, body, context);
    let mut is_test = false;
    let mut skipped = false;
    let mut sibling = node.prev_named_sibling();
    while let Some(previous) = sibling {
        match previous.kind() {
            "attribute_item" => {
                let inner = attribute(previous, source);
                is_test |= TEST_ATTRIBUTES.contains(&attribute_name(inner));
                skipped |= ignores(inner) == Some(false);
                if attribute_name(inner) == "should_panic" {
                    checks.declared(node_start_line(previous));
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        sibling = previous.prev_named_sibling();
    }
    if !is_test {
        scan.helpers.push(helper_from(&name, body, source, checks));
        return;
    }
    if node.child_by_field_name("return_type").is_some() {
        result_checks(node, body, source, &mut checks);
    }
    scan.tests.push(TestCase {
        name,
        start_line: node_start_line(node),
        end_line: node_end_line(node),
        skipped,
        empty: children(body).is_empty(),
        checks,
    });
}

/// In a test that returns `Result`, `?`, a returned error and a final expression other than
/// `Ok(...)` can fail it.
fn result_checks(owner: Node<'_>, body: Node<'_>, source: &str, checks: &mut Checks) {
    visit(body, &mut |node| {
        match node.kind() {
            "try_expression" if belongs_to(node, owner, FUNCTIONS) => {
                checks.push(Kind::Implicit, node, source);
            }
            "return_expression"
                if belongs_to(node, owner, FUNCTIONS)
                    && children(node)
                        .first()
                        .is_some_and(|value| !node_text(*value, source).starts_with("Ok(")) =>
            {
                checks.push(Kind::Real, node, source);
            }
            _ => {}
        }
        true
    });
    // The parser wraps a final `match` or `if` in a statement; only a semicolon makes it one.
    if let Some(last) = children(body).last()
        && last.kind() != "let_declaration"
        && !node_text(*last, source).ends_with(';')
        && !node_text(*last, source).starts_with("Ok(")
    {
        checks.push(Kind::Implicit, *last, source);
    }
}

/// What a step function checks.
pub(super) fn step_checks(path: &str, source: &str, function: Node<'_>) -> Option<Checks> {
    let context = Context {
        path,
        source,
        module_names: OwnNames::default(),
    };
    let body = function.child_by_field_name("body")?;
    Some(checks(function, body, &context))
}

fn checks(owner: Node<'_>, body: Node<'_>, context: &Context<'_>) -> Checks {
    let source = context.source;
    let mut checks = Checks::default();
    let mut names = context.module_names.clone();
    visit(body, &mut |node| {
        track_name(node, context.path, source, &mut names);
        match node.kind() {
            "macro_invocation" => macro_check(node, context, &names, &mut checks),
            "call_expression" => call(node, source, &mut checks),
            "return_expression"
                if belongs_to(node, owner, FUNCTIONS)
                    && children(node)
                        .iter()
                        .all(|value| node_text(*value, source).starts_with("Ok(")) =>
            {
                checks.plain_return(node);
            }
            _ => {}
        }
        true
    });
    checks
}

fn call(node: Node<'_>, source: &str, checks: &mut Checks) {
    let arguments = node
        .child_by_field_name("arguments")
        .map_or_default(children);
    for argument in &arguments {
        if argument.kind() == "identifier" {
            checks.call(node_text(*argument, source), node.start_byte(), false);
        }
    }
    let Some(mut function) = node.child_by_field_name("function") else {
        return;
    };
    let generic = function.kind() == "generic_function";
    if generic && let Some(inner) = function.child_by_field_name("function") {
        function = inner;
    }
    let position = node.start_byte();
    match function.kind() {
        "field_expression" => {
            let name = field_text(function, source, "field");
            let receiver = field_text(function, source, "value");
            if matches!(name, "unwrap" | "expect" | "unwrap_err" | "expect_err") {
                checks.push(Kind::Implicit, node, source);
            } else if matches!(name, "compile_fail" | "pass") || looks_asserting(name) {
                checks.push(Kind::Real, node, source);
            } else if receiver == "self" {
                checks.call(name, position, false);
            } else {
                checks.member(name, position, false);
            }
        }
        "identifier" | "scoped_identifier" => {
            let path = node_text(function, source);
            let (owner, name) = path.rsplit_once("::").unwrap_or(("", path));
            let owner = owner.rsplit("::").next().unwrap_or(owner);
            if generic && arguments.is_empty() && BOUND_CHECK.is_match(name) {
                checks.push(Kind::Implicit, node, source);
            } else if owner != "Self" && owner.starts_with(|ch: char| ch.is_ascii_uppercase()) {
                checks.member(name, position, looks_asserting(name));
            } else {
                checks.call(name, position, looks_asserting(name));
            }
        }
        _ => {}
    }
}

// ── Macros ──────────────────────────────────────────────────────────────────────────────────

fn macro_name<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    let path = field_text(node, source, "macro");
    path.rsplit("::").next().unwrap_or(path)
}

/// The text between a macro's brackets, and where it starts.
fn macro_arguments<'a>(node: Node<'_>, source: &'a str) -> Option<(&'a str, usize)> {
    let tokens = children(node)
        .into_iter()
        .find(|child| child.kind() == "token_tree")?;
    let start = tokens.start_byte() + 1;
    Some((source.get(start..tokens.end_byte().checked_sub(1)?)?, start))
}

fn macro_check(node: Node<'_>, context: &Context<'_>, names: &OwnNames, checks: &mut Checks) {
    let source = context.source;
    let name = macro_name(node, source);
    let Some((text, _)) = macro_arguments(node, source) else {
        return;
    };
    match name {
        "panic" | "unreachable" | "todo" | "unimplemented" | "check" | "require" | "ensure"
        | "bail" => {
            checks.push(Kind::Real, node, source);
        }
        "assert" | "prop_assert" | "debug_assert" => {
            let blanked = blank(text, Syntax::Rust);
            let condition = split_args(text, &blanked).first().copied().unwrap_or("");
            let kind = if is_true(condition) {
                Kind::AlwaysTrue
            } else if searches_own_source(condition, context.path, names) {
                Kind::OwnSource
            } else {
                Kind::Real
            };
            checks.push(kind, node, source);
        }
        "assert_eq" | "prop_assert_eq" | "debug_assert_eq" => {
            let args = split_args(text, &blank(text, Syntax::Rust));
            let same = matches!(args[..], [left, right, ..] if same_operand(left, right));
            let kind = if same { Kind::AlwaysTrue } else { Kind::Real };
            checks.push(kind, node, source);
        }
        _ => {
            checks.call(
                &format!("{name}!"),
                node.start_byte(),
                looks_asserting(name) || name.contains("assert"),
            );
            // The parser leaves the arguments of other macros as raw tokens.
            let nested = token_checks(node, source);
            checks.assertions.extend(nested.assertions);
        }
    }
}

/// Checks written inside tokens the parser does not structure.
fn token_checks(node: Node<'_>, source: &str) -> Checks {
    let mut checks = Checks::default();
    let blanked = blank(node_text(node, source), Syntax::Rust);
    if NESTED_CHECK.is_match(&blanked) {
        checks.push(Kind::Real, node, source);
    } else if NESTED_UNWRAP.is_match(&blanked) {
        checks.push(Kind::Implicit, node, source);
    }
    checks
}

fn is_true(condition: &str) -> bool {
    let compacted = compact(condition);
    compacted == "true"
        || compacted == "!false"
        || compacted.ends_with("||true")
        || compacted.starts_with("true||")
        || equality_sides(condition, Syntax::Rust)
            .is_some_and(|(left, right)| same_operand(left, right))
}

/// The functions inside `proptest! { ... }`, whose bodies are parsed separately because the
/// `x in strategy` parameters are not Rust.
fn proptest(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let Some((text, offset)) = macro_arguments(node, context.source) else {
        return;
    };
    let blanked = blank(text, Syntax::Rust);
    let mut previous_end = 0;
    let mut at = 0;
    while let Some(found) = PROPTEST_FN.captures_at(&blanked, at) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            break;
        };
        let body = matching(&blanked, whole.end() - 1)
            .and_then(|close| blanked[close..].find('{').map(|open| close + open))
            .and_then(|open| matching(&blanked, open).map(|close| open..close + 1));
        let Some(body) = body else {
            break;
        };
        let attributes = &blanked[previous_end..whole.start()];
        previous_end = body.end;
        at = body.end;
        if !attributes.contains("#[test]") {
            continue;
        }
        let first_line = line_at(context.source, offset + whole.start());
        let body_line = line_at(context.source, offset + body.start);
        let skipped = attributes.contains("#[ignore");
        if skipped {
            scan.marker(first_line, context.source);
        }
        let wrapped = format!("fn body() {}", &text[body.clone()]);
        let Some(tree) = parse(TestLang::Rust, &wrapped) else {
            continue;
        };
        let Some(function) = children(tree.root_node()).first().copied() else {
            continue;
        };
        let Some(block) = function.child_by_field_name("body") else {
            continue;
        };
        let inner = Context {
            path: context.path,
            source: &wrapped,
            module_names: context.module_names.clone(),
        };
        let mut checks = checks(function, block, &inner);
        let shift = body_line.saturating_sub(1);
        for Assertion { line, end_line, .. } in &mut checks.assertions {
            *line += shift;
            *end_line += shift;
        }
        for (_, line) in &mut checks.returns {
            *line += shift;
        }
        scan.tests.push(TestCase {
            name: name.as_str().to_owned(),
            start_line: first_line,
            end_line: line_at(context.source, offset + body.end),
            skipped,
            empty: children(block).is_empty(),
            checks,
        });
    }
}

fn line_at(source: &str, offset: usize) -> u32 {
    row_line(
        source
            .bytes()
            .take(offset)
            .filter(|byte| *byte == b'\n')
            .count(),
    )
}

// ── The test's own source ───────────────────────────────────────────────────────────────────

fn track_name(node: Node<'_>, path: &str, source: &str, names: &mut OwnNames) {
    let field = match node.kind() {
        "let_declaration" => "pattern",
        "const_item" | "static_item" => "name",
        _ => return,
    };
    let own = is_own_text(field_text(node, source, "value"), path).then_some(Own::Source);
    names.assign(field_text(node, source, field), own);
}

/// Whether an expression is exactly this file's text. A part of it, such as the source cut
/// before the test module, is not.
fn is_own_text(value: &str, path: &str) -> bool {
    let value = compact(value);
    OWN_TEXT.captures(&value).is_some_and(|found| {
        if let Some(included) = found.name("include") {
            names_file(included.as_str(), path)
        } else {
            found
                .name("read")
                .is_some_and(|read| read.as_str() == "file!()" || names_file(read.as_str(), path))
        }
    })
}

/// Whether a path expression names the file at `path`: a literal beside it, or
/// `concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")`.
fn names_file(expression: &str, path: &str) -> bool {
    let expression = expression.trim_end_matches(',').trim_start_matches('&');
    if let Some(rest) = expression.strip_prefix(r#"concat!(env!("CARGO_MANIFEST_DIR"),""#) {
        let from_crate = rest
            .trim_end_matches(')')
            .trim_end_matches(',')
            .trim_end_matches('"');
        return format!("/{path}").ends_with(from_crate) && from_crate.starts_with('/');
    }
    expression
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|literal| resolve_beside(path, literal).as_deref() == Some(path))
}

fn searches_own_source(condition: &str, path: &str, names: &OwnNames) -> bool {
    let condition = compact(condition);
    CONTAINS_LITERAL.captures(&condition).is_some_and(|found| {
        let text = found.name("text").map_or("", |text| text.as_str());
        names.get(text) == Some(Own::Source) || is_own_text(text, path)
    })
}
