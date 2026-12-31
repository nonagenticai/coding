//! Go tests: `testing`, testify, gomega and quicktest.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::{
    Checks, FileScan, Kind, TestCase, belongs_to, children, field_text, helper_from,
    looks_asserting, node_end_line, node_start_line, node_text, same_operand, visit,
};

static HANDLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\w+)\s+\*?testing\.(?:T|F|TB)\b").expect("go test handle"));

/// `r := require.New(t)`: a checker that holds the test handle.
static CHECKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(\w+)\s*:?=\s*(?:assert|require|is|qt|quicktest|check)\.New\(")
        .expect("go checker")
});

const FUNCTIONS: &[&str] = &["func_literal"];
const FAILURES: &[&str] = &["Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow"];
const EQUALITY_CHECKS: &[&str] = &["Equal", "EqualValues", "Exactly", "Same", "ElementsMatch"];

pub(super) fn scan(source: &str, root: Node<'_>, scan: &mut FileScan) {
    visit(root, &mut |node| {
        match node.kind() {
            "function_declaration" | "method_declaration" => function(node, source, scan),
            "call_expression" => {
                let skips = node
                    .child_by_field_name("function")
                    .is_some_and(|function| {
                        matches!(
                            field_text(function, source, "field"),
                            "Skip" | "Skipf" | "SkipNow"
                        )
                    });
                if skips {
                    // `if testing.Short() { t.Skip() }` still runs the test otherwise.
                    let mut above = node.parent();
                    while let Some(parent) = above.filter(|parent| {
                        matches!(
                            parent.kind(),
                            "expression_statement" | "statement_list" | "block"
                        )
                    }) {
                        above = parent.parent();
                    }
                    let conditional = !above.is_some_and(|owner| {
                        matches!(owner.kind(), "function_declaration" | "method_declaration")
                    });
                    scan.skip(node_start_line(node), source, conditional);
                }
            }
            _ => {}
        }
        true
    });
}

fn function(node: Node<'_>, source: &str, scan: &mut FileScan) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let name = field_text(node, source, "name").to_owned();
    let parameters = field_text(node, source, "parameters");
    let named = ["Test", "Fuzz"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.starts_with(|ch: char| ch.is_ascii_lowercase()))
    });
    let is_test = named
        && if node.kind() == "method_declaration" {
            // A testify suite method takes no parameters.
            compact_is_empty(parameters) && source.contains("suite")
        } else {
            HANDLE.is_match(parameters)
        };
    let checks = checks(node, body, source, is_test);
    if is_test {
        scan.tests.push(TestCase {
            name,
            start_line: node_start_line(node),
            end_line: node_end_line(node),
            skipped: false,
            empty: is_empty(body),
            checks,
        });
    } else {
        scan.helpers.push(helper_from(&name, body, source, checks));
    }
}

fn compact_is_empty(parameters: &str) -> bool {
    parameters
        .chars()
        .all(|ch| ch.is_whitespace() || matches!(ch, '(' | ')'))
}

fn is_empty(body: Node<'_>) -> bool {
    children(body)
        .iter()
        .all(|child| child.kind() == "statement_list" && children(*child).is_empty())
}

/// The first group of every match.
fn names_in<'a>(pattern: &Regex, text: &'a str) -> BTreeSet<&'a str> {
    pattern
        .captures_iter(text)
        .filter_map(|found| found.get(1).map(|name| name.as_str()))
        .collect()
}

fn checks(owner: Node<'_>, body: Node<'_>, source: &str, is_test: bool) -> Checks {
    let checkers = names_in(&CHECKER, node_text(owner, source));
    let mut handles = names_in(&HANDLE, node_text(owner, source));
    handles.extend(&checkers);
    // A suite method checks through its receiver: `s.Equal(...)`, `s.T().Fatal(...)`.
    let receiver = field_text(owner, source, "receiver")
        .trim_start_matches('(')
        .split_whitespace()
        .next()
        .filter(|_| is_test)
        .unwrap_or("");
    handles.insert("t");
    let names = Names {
        handles,
        checkers,
        receiver,
    };
    let mut checks = Checks::default();
    visit(body, &mut |node| {
        match node.kind() {
            "call_expression" => call(node, source, &names, &mut checks),
            "return_statement"
                if belongs_to(node, owner, FUNCTIONS) && children(node).is_empty() =>
            {
                checks.plain_return(node);
            }
            _ => {}
        }
        true
    });
    checks
}

/// The names in a test that can fail it.
struct Names<'a> {
    handles: BTreeSet<&'a str>,
    checkers: BTreeSet<&'a str>,
    receiver: &'a str,
}

fn call(node: Node<'_>, source: &str, names: &Names<'_>, checks: &mut Checks) {
    let Names {
        handles,
        checkers,
        receiver,
    } = names;
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let args = node
        .child_by_field_name("arguments")
        .map_or_default(children);
    let position = node.start_byte();
    // By convention a function that is given the test handle can fail the test.
    let takes_handle = args
        .iter()
        .any(|argument| handles.contains(node_text(*argument, source)));
    if function.kind() == "identifier" {
        let name = node_text(function, source);
        match name {
            "panic" => checks.push(Kind::Real, node, source),
            // gomega: `Expect(x)` checks nothing until `.To(...)` is called on it.
            "Expect" | "Eventually" | "Consistently" => {
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "selector_expression")
                {
                    checks.push(Kind::Real, node, source);
                }
            }
            _ => checks.call(name, position, takes_handle || looks_asserting(name)),
        }
        return;
    }
    if function.kind() != "selector_expression" {
        return;
    }
    let field = field_text(function, source, "field");
    let operand = field_text(function, source, "operand");
    let on_suite = !receiver.is_empty()
        && (operand == *receiver || operand.starts_with(&format!("{receiver}.")));
    if FAILURES.contains(&field) && (handles.contains(operand) || operand.ends_with(".T()")) {
        checks.push(Kind::Real, node, source);
    } else if field == "New" || field == "Run" && handles.contains(operand) {
        // `require.New(t)` builds a checker; a subtest's own checks are read from its body.
    } else if matches!(operand, "assert" | "require" | "is")
        || checkers.contains(operand)
        || on_suite
    {
        let rest = usize::from(takes_handle);
        let operands = args.get(rest..).unwrap_or_default();
        checks.push(testify_kind(field, operands, source), node, source);
    } else if matches!(field, "Assert" | "Check") {
        checks.push(Kind::Real, node, source);
    } else {
        checks.member(field, position, takes_handle || looks_asserting(field));
    }
}

fn testify_kind(name: &str, args: &[Node<'_>], source: &str) -> Kind {
    let text = |index: usize| args.get(index).map_or("", |node| node_text(*node, source));
    let name = name.strip_suffix('f').unwrap_or(name);
    let always = match name {
        "True" => text(0) == "true",
        "False" => text(0) == "false",
        "Nil" | "NoError" => text(0) == "nil",
        _ => EQUALITY_CHECKS.contains(&name) && same_operand(text(0), text(1)),
    };
    if always { Kind::AlwaysTrue } else { Kind::Real }
}
