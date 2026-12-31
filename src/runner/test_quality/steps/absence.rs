//! Which checks only say that something is not there. Such a check also passes on an error page.

use tree_sitter::Node;

use super::super::{children, compact, field_text, node_text};

/// How deep a condition is read.
const MAX_CONDITION_DEPTH: usize = 32;

const PRESENCE_CALLS: &[&str] = &[
    "contains",
    "contains_key",
    "exists",
    "find",
    "has",
    "includes",
    "is_displayed",
    "is_match",
    "is_some",
    "is_visible",
    "isVisible",
    "match",
    "search",
    "some",
    "test",
];
const ABSENCE_CALLS: &[&str] = &["is_empty", "is_hidden", "is_none", "isEmpty", "isHidden"];

/// Whether a condition, or its opposite when `negated`, only says that something is not there.
/// What cannot be told counts as a real check.
pub(super) fn says_absent(condition: Node<'_>, source: &str, negated: bool) -> bool {
    // A check on the address rules out a redirect to a login or error page.
    !about_address(condition, source) && absent(condition, source, negated, MAX_CONDITION_DEPTH)
}

pub(super) fn about_address(node: Node<'_>, source: &str) -> bool {
    let text = node_text(node, source).to_ascii_lowercase();
    text.contains("url") || text.contains("pathname")
}

fn absent(node: Node<'_>, source: &str, negated: bool, depth: usize) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    let inner = |negated| {
        children(node)
            .first()
            .is_some_and(|inner| absent(*inner, source, negated, depth))
    };
    match node.kind() {
        "parenthesized_expression"
        | "await_expression"
        | "await"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "reference_expression"
        | "try_expression" => inner(negated),
        "arrow_function" => node
            .child_by_field_name("body")
            .is_some_and(|body| absent(body, source, negated, depth)),
        "not_operator" => inner(!negated),
        "unary_expression" if node_text(node, source).starts_with('!') => inner(!negated),
        "binary_expression" | "boolean_operator" | "comparison_operator" => {
            let Some((left, operator, right)) = operands(node, source) else {
                return false;
            };
            match operator {
                "&&" | "||" | "and" | "or" => {
                    absent(left, source, negated, depth) && absent(right, source, negated, depth)
                }
                "in" => negated,
                "not in" => !negated,
                "==" | "===" | "is" => equal_absent(left, right, source, negated, depth),
                "!=" | "!==" | "is not" | "<>" => {
                    equal_absent(left, right, source, !negated, depth)
                }
                ">" | ">=" | "<" | "<=" if is_count(left, source) => {
                    let not_zero = matches!(
                        (operator, node_text(right, source)),
                        (">", "0") | (">=", "1")
                    );
                    let zero = matches!(
                        (operator, node_text(right, source)),
                        ("<", "1") | ("<=", "0")
                    );
                    not_zero && negated || zero && !negated
                }
                _ => false,
            }
        }
        "call_expression" | "call" => {
            let name = called_name(node, source);
            PRESENCE_CALLS.contains(&name) && negated || ABSENCE_CALLS.contains(&name) && !negated
        }
        _ => false,
    }
}

/// Whether `left == right`, or its opposite when `negated`, only says that something is absent.
pub(super) fn equality_says_absent(
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    negated: bool,
) -> bool {
    !about_address(left, source) && equal_absent(left, right, source, negated, MAX_CONDITION_DEPTH)
}

fn equal_absent(
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    negated: bool,
    depth: usize,
) -> bool {
    match compact(node_text(right, source)).as_str() {
        "true" | "True" => absent(left, source, negated, depth),
        "false" | "False" => absent(left, source, !negated, depth),
        "null" | "undefined" | "None" | "[]" | "()" => !negated,
        "0" => !negated && is_count(left, source),
        "-1" => {
            let left = node_text(left, source);
            !negated && (left.contains("indexOf(") || left.contains(".find("))
        }
        _ => false,
    }
}

/// Whether an expression counts elements.
fn is_count(node: Node<'_>, source: &str) -> bool {
    let text = compact(node_text(node, source));
    let text = text.trim_matches(['(', ')']);
    text.starts_with("len(")
        || [
            ".count", ".count(", ".length", ".len", ".len(", ".size", ".size(",
        ]
        .iter()
        .any(|end| text.ends_with(end))
}

fn operands<'t>(node: Node<'t>, source: &'t str) -> Option<(Node<'t>, &'t str, Node<'t>)> {
    if node.kind() == "comparison_operator" {
        let mut cursor = node.walk();
        let operators: Vec<&str> = node
            .children_by_field_name("operators", &mut cursor)
            .map(|operator| operator.kind())
            .collect();
        return match (&children(node)[..], &operators[..]) {
            ([left, right], [operator]) => Some((*left, *operator, *right)),
            _ => None,
        };
    }
    Some((
        node.child_by_field_name("left")?,
        field_text(node, source, "operator"),
        node.child_by_field_name("right")?,
    ))
}

/// The last name of what a call calls: `isVisible` in `page.getByText('x').isVisible()`.
pub(super) fn called_name<'a>(call: Node<'_>, source: &'a str) -> &'a str {
    let Some(mut function) = call.child_by_field_name("function") else {
        return "";
    };
    if let Some(inner) = function.child_by_field_name("function")
        && function.kind() == "generic_function"
    {
        function = inner;
    }
    ["property", "attribute", "field", "name"]
        .iter()
        .find_map(|field| function.child_by_field_name(field))
        .map_or_else(
            || {
                if function.kind() == "identifier" {
                    node_text(function, source)
                } else {
                    ""
                }
            },
            |name| node_text(name, source),
        )
}

/// For a `throw`, `raise` or `panic!` in an `if`: whether it only fires when something is there.
pub(super) fn guard_says_absent(node: Node<'_>, source: &str) -> bool {
    let mut current = node.parent();
    let mut otherwise = false;
    while let Some(ancestor) = current {
        match ancestor.kind() {
            "statement_block" | "block" | "expression_statement" | "return_expression" => {}
            "else_clause" => otherwise = true,
            "if_statement" | "if_expression" | "elif_clause" => {
                return ancestor
                    .child_by_field_name("condition")
                    .is_some_and(|condition| says_absent(condition, source, !otherwise));
            }
            _ => return false,
        }
        current = ancestor.parent();
    }
    false
}
