//! Step definitions in Rust: `cucumber`.

use tree_sitter::Node;

use super::super::lexer::{Syntax, blank, split_args};
use super::super::{
    Kind, TestLang, children, field_text, node_start_line, node_text, parse, rust, visit,
};
use super::absence::{called_name, guard_says_absent, says_absent};
use super::pattern::{Bounds, Written};
use super::{Body, FileSteps, Found, unescape};
use crate::intelligence::gherkin::StepRole;

pub(super) fn read(path: &str, source: &str, root: Node<'_>) -> FileSteps {
    let mut file = FileSteps::default();
    // Another framework with the same attribute names and its own placeholders.
    if source.contains("rstest_bdd") {
        return file;
    }
    visit(root, &mut |node| {
        if node.kind() == "attribute_item"
            && let Some(attribute) = children(node).first()
        {
            match attribute_name(*attribute, source) {
                "given" => step(path, source, root, node, StepRole::Given, &mut file),
                "when" => step(path, source, root, node, StepRole::When, &mut file),
                "then" => step(path, source, root, node, StepRole::Then, &mut file),
                "param" => parameter(node, source, &mut file),
                _ => {}
            }
        }
        true
    });
    file
}

fn attribute_name<'a>(attribute: Node<'_>, source: &'a str) -> &'a str {
    let path = children(attribute)
        .first()
        .map_or("", |path| node_text(*path, source));
    path.rsplit("::").next().unwrap_or(path)
}

/// The item an attribute belongs to.
fn item(attribute: Node<'_>) -> Option<Node<'_>> {
    let mut next = attribute.next_named_sibling();
    while let Some(sibling) = next {
        if !matches!(
            sibling.kind(),
            "attribute_item" | "line_comment" | "block_comment"
        ) {
            return Some(sibling);
        }
        next = sibling.next_named_sibling();
    }
    None
}

/// The string arguments of an attribute with the name before each: `expr = "..."`.
fn string_arguments<'a>(attribute_item: Node<'_>, source: &'a str) -> Vec<(&'a str, String)> {
    let tokens = children(attribute_item)
        .first()
        .and_then(|attribute| attribute.child_by_field_name("arguments"))
        .map_or_default(children);
    let mut name = "";
    let mut found = Vec::new();
    for token in tokens {
        match token.kind() {
            "string_literal" | "raw_string_literal" => {
                if let Some(text) = string(node_text(token, source)) {
                    found.push((name, text));
                }
                name = "";
            }
            _ => name = node_text(token, source),
        }
    }
    found
}

/// The value of a string literal; `None` for byte and C strings.
fn string(text: &str) -> Option<String> {
    if let Some(raw) = text.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        return raw
            .get(hashes + 1..raw.len().checked_sub(hashes + 1)?)
            .map(str::to_owned);
    }
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    Some(unescape(inner, false))
}

fn step(
    path: &str,
    source: &str,
    root: Node<'_>,
    attribute: Node<'_>,
    role: StepRole,
    file: &mut FileSteps,
) {
    let Some(function) = item(attribute).filter(|item| item.kind() == "function_item") else {
        return;
    };
    let arguments = string_arguments(attribute, source);
    let (written, text) = match arguments.into_iter().next() {
        Some(("", text)) => (Written::Exact(text.clone()), text),
        Some(("expr", text)) => (Written::Cucumber(text.clone()), text),
        Some(("regex", text)) => (
            Written::Regex {
                text: text.clone(),
                flags: String::new(),
                bounds: Bounds::Anywhere,
            },
            text,
        ),
        _ => (Written::Unread, node_text(attribute, source).to_owned()),
    };
    file.found.push(Found {
        line: node_start_line(attribute),
        role: Some(role),
        by_keyword: true,
        text,
        written,
        body: body(path, source, root, function),
    });
}

/// `#[param(name = "color", regex = "red|blue")]` on a type that derives `Parameter`.
fn parameter(attribute: Node<'_>, source: &str, file: &mut FileSteps) {
    let arguments = string_arguments(attribute, source);
    let value = |key: &str| {
        arguments
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, text)| text.clone())
    };
    let name = value("name").or_else(|| {
        // Without a name it is the type's name in lower case.
        item(attribute).map(|item| field_text(item, source, "name").to_lowercase())
    });
    if let Some(name) = name {
        file.parameters.push((name, vec![value("regex")]));
    }
}

// ── What a step checks ──────────────────────────────────────────────────────────────────────

fn body(path: &str, source: &str, root: Node<'_>, function: Node<'_>) -> Body {
    let Some(mut checks) = rust::step_checks(path, source, function) else {
        return Body::unknown();
    };
    let block = function.child_by_field_name("body");
    let returns_result = field_text(function, source, "return_type").contains("Result");
    if returns_result && let Some(block) = block {
        visit(block, &mut |node| {
            if node.kind() == "call_expression" && called_name(node, source) == "Err" {
                checks.push(Kind::Real, node, source);
            }
            true
        });
    }
    let mut body = Body::read(checks, function, root, source, is_absence);
    // The result of another call decides whether the step fails.
    body.unknown = returns_result
        && block
            .and_then(|block| children(block).last().copied())
            .is_some_and(|last| {
                let text = node_text(last, source);
                // The parser wraps a final `match` or `if` in a statement.
                last.kind() != "let_declaration"
                    && !text.ends_with(';')
                    && !text.starts_with("Ok(")
                    && !text.starts_with("Err(")
            });
    body
}

/// Whether a check only says that something is not there.
fn is_absence(node: Node<'_>, source: &str) -> bool {
    if node.kind() == "call_expression" && called_name(node, source) == "Err" {
        return guard_says_absent(node, source);
    }
    if node.kind() != "macro_invocation" {
        return false;
    }
    let path = field_text(node, source, "macro");
    let name = path.rsplit("::").next().unwrap_or(path);
    if name == "panic" {
        return guard_says_absent(node, source);
    }
    let Some(tokens) = children(node)
        .into_iter()
        .find(|child| child.kind() == "token_tree")
        .map(|tokens| node_text(tokens, source))
    else {
        return false;
    };
    let Some(text) = tokens.get(1..tokens.len().saturating_sub(1)) else {
        return false;
    };
    let args = split_args(text, &blank(text, Syntax::Rust));
    match (name, &args[..]) {
        ("assert" | "debug_assert", [condition, ..]) => condition_says_absent(condition),
        ("assert_eq" | "debug_assert_eq", [left, right, ..]) => {
            condition_says_absent(&format!("{left} == {right}"))
        }
        _ => false,
    }
}

/// The parser leaves macro arguments as raw tokens, so a condition is parsed on its own.
fn condition_says_absent(condition: &str) -> bool {
    let wrapped = format!("fn check() {{ ({condition}); }}");
    let Some(tree) = parse(TestLang::Rust, &wrapped) else {
        return false;
    };
    let mut absent = None;
    visit(tree.root_node(), &mut |node| {
        if absent.is_none() && node.kind() == "parenthesized_expression" {
            absent = Some(says_absent(node, &wrapped, false));
        }
        absent.is_none()
    });
    absent.unwrap_or(false)
}
