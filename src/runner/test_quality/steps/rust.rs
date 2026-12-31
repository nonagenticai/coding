//! Step definitions in Rust: `cucumber`.

use tree_sitter::Node;

use super::super::lexer::{Syntax, blank, split_args};
use super::super::{
    Checks, Kind, TestLang, children, field_text, node_start_line, node_text, parse, rust,
    starts_with_word, visit,
};
use super::absence::{called_name, guard_says_absent, says_absent};
use super::pattern::{Bounds, Written};
use super::{BARE_WAITS, Body, FileSteps, Found, is_explicit, unescape};
use crate::intelligence::gherkin::StepRole;

/// Browser actions. That one succeeds says nothing about its outcome.
const ACTIONS: &[&str] = &[
    "back",
    "check",
    "clear",
    "click",
    "close",
    "context_click",
    "dblclick",
    "double_click",
    "fill",
    "focus",
    "forward",
    "goto",
    "hover",
    "press",
    "refresh",
    "reload",
    "screenshot",
    "scroll_into_view",
    "select_option",
    "send_keys",
    "set_checked",
    "sleep",
    "submit",
    "tap",
    "type",
    "type_text",
    "uncheck",
];
/// Calls that pass a failure on: the call before them is the one that fails.
const ADAPTERS: &[&str] = &[
    "context",
    "expect",
    "map_err",
    "ok_or",
    "ok_or_else",
    "unwrap",
    "with_context",
];
/// Calls that look into an option of a field.
const ACCESSORS: &[&str] = &[
    "as_deref",
    "as_deref_mut",
    "as_mut",
    "as_ref",
    "get_or_insert",
    "get_or_insert_with",
];
/// The longest expression whose failure is looked into, in bytes.
const MAX_FAILURE_BYTES: usize = 8 * 1024;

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
        body: body(path, source, root, function, role),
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

/// What it says that a call fails: `client.find(css).await.expect("a total")`, `load()?`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// Something a lookup or wait names is not there.
    Check,
    /// An action could not be done.
    Act,
    /// A field holds nothing: the step was not prepared, or a result is missing.
    Access,
    Unknown,
}

fn failure(text: &str) -> Failure {
    if text.len() > MAX_FAILURE_BYTES {
        return Failure::Unknown;
    }
    let blanked = blank(text, Syntax::Rust);
    let called = called(&blanked);
    let name = called
        .iter()
        .rev()
        .find(|name| !ADAPTERS.contains(name) && !ACCESSORS.contains(name));
    let Some(name) = name else {
        return if is_field(&blanked) {
            Failure::Access
        } else {
            Failure::Unknown
        };
    };
    if ACTIONS.contains(name) || BARE_WAITS.contains(name) {
        Failure::Act
    } else if !name.ends_with("_all")
        && starts_with_word(name, &["find", "for", "locate", "query", "wait"])
    {
        Failure::Check
    } else {
        Failure::Unknown
    }
}

/// Whether the value an expression starts with is a field, as in `world.client.as_ref()`. A local
/// variable may hold the result of a lookup.
fn is_field(blanked: &str) -> bool {
    let value = match blanked.split_once('(') {
        Some((before, _)) => before.rsplit_once('.').map_or("", |(value, _)| value),
        None => blanked.trim_end_matches('?'),
    };
    let value = value.trim();
    value
        .rsplit_once('.')
        .is_some_and(|(_, field)| field != "await")
}

/// The names an expression calls one after the other, without those in arguments. A call without
/// a plain name gives an empty one.
fn called(blanked: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut depth = 0_usize;
    for (at, ch) in blanked.char_indices() {
        match ch {
            '(' | '[' | '{' => {
                if depth == 0 && ch == '(' {
                    let before = blanked[..at].trim_end();
                    let name =
                        before.trim_end_matches(|ch: char| ch.is_alphanumeric() || ch == '_');
                    names.push(&before[name.len()..]);
                }
                depth += 1;
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    names
}

/// Count the failure of a lookup or wait as a check, and note one that is not known to be one.
pub(super) fn count_failures(checks: &mut Checks) {
    for assertion in &mut checks.assertions {
        if assertion.kind == Kind::Implicit {
            match failure(&assertion.text) {
                Failure::Check => assertion.kind = Kind::Real,
                Failure::Act | Failure::Access => {}
                Failure::Unknown => checks.undecided = true,
            }
        }
    }
}

/// The same for a function that steps call. An empty field whose value nothing uses is all such a
/// line can fail on, so it may be the result that the step is about.
pub(super) fn count_helper_failures(checks: &mut Checks) {
    count_failures(checks);
    checks.undecided |= checks.assertions.iter().any(|assertion| {
        assertion.kind == Kind::Implicit
            && assertion.discarded
            && failure(&assertion.text) == Failure::Access
    });
}

fn body(path: &str, source: &str, root: Node<'_>, function: Node<'_>, role: StepRole) -> Body {
    let Some(mut checks) = rust::step_checks(path, source, function) else {
        return Body::unknown();
    };
    count_failures(&mut checks);
    // Only of a Then step may an empty field be the result it is about.
    let on_access = role == StepRole::Then;
    let mut unknown = checks.undecided
        || on_access
            && checks.assertions.iter().any(|assertion| {
                assertion.kind == Kind::Implicit && failure(&assertion.text) == Failure::Access
            });
    let block = function
        .child_by_field_name("body")
        .filter(|_| field_text(function, source, "return_type").contains("Result"));
    if let Some(block) = block {
        visit(block, &mut |node| {
            if node.kind() == "call_expression" && called_name(node, source) == "Err" {
                checks.push(Kind::Real, node, source);
            }
            if node.kind() == "try_expression" {
                match failure(node_text(node, source)) {
                    Failure::Check => checks.push(Kind::Real, node, source),
                    Failure::Act => {}
                    Failure::Access => unknown |= on_access,
                    Failure::Unknown => unknown = true,
                }
            }
            true
        });
    }
    // Next to a check of its own it does not matter what else can fail.
    unknown &= !checks.assertions.iter().any(is_explicit);
    // The result of another call decides whether the step fails.
    let last = block.and_then(|block| children(block).last().copied());
    if let Some(last) = last.filter(|last| hands_result_on(*last, source)) {
        // The parser wraps a final `match` or `if` in a statement.
        let is_call = matches!(last.kind(), "call_expression" | "await_expression");
        match failure(node_text(last, source)) {
            Failure::Act => {}
            Failure::Check if is_call => checks.push(Kind::Real, last, source),
            _ => unknown = true,
        }
    }
    let mut body = Body::read(checks, function, root, source, is_absence);
    body.unknown = unknown;
    body
}

/// Whether the last expression of a function gives the result of something else.
fn hands_result_on(last: Node<'_>, source: &str) -> bool {
    let text = node_text(last, source);
    last.kind() != "let_declaration"
        && !text.ends_with(';')
        && !text.starts_with("Ok(")
        && !text.starts_with("Err(")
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
