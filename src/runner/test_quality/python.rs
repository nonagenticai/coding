//! Python tests: pytest and unittest.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::{
    Checks, FileScan, Helper, Kind, Own, OwnNames, TestCase, belongs_to, children, compact,
    field_text, is_test_path, looks_asserting, node_end_line, node_start_line, node_text,
    same_operand, visit,
};

static SKIP_DECORATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^@(?:pytest\.mark\.(?:skip|skipif|xfail)\b|(?:unittest\.)?(?:skip(?:If|Unless)?|expectedFailure)\b)",
    )
    .expect("python skip decorator")
});
static SKIP_MARK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmark\.(?:skip|skipif|xfail)\b").expect("python skip mark"));

const SKIP_CALLS: &[&str] = &[
    "pytest.skip",
    "pytest.xfail",
    "unittest.skipTest",
    "self.skipTest",
];
const FUNCTIONS: &[&str] = &["function_definition", "lambda"];
/// unittest and numpy checks that pass when their first two arguments are equal.
const EQUALITY_CHECKS: &[&str] = &[
    "assertEqual",
    "assertEquals",
    "assertIs",
    "assertListEqual",
    "assertDictEqual",
    "assertSetEqual",
    "assertTupleEqual",
    "assertCountEqual",
    "assertSequenceEqual",
    "assertMultiLineEqual",
    "assertAlmostEqual",
    "assertGreaterEqual",
    "assertLessEqual",
    "assert_equal",
    "assert_array_equal",
    "assert_allclose",
];

struct Context<'a> {
    source: &'a str,
    /// Whether pytest or unittest would read this file.
    test_file: bool,
    module_names: OwnNames,
}

pub(super) fn scan(path: &str, source: &str, root: Node<'_>, scan: &mut FileScan) {
    let mut module_names = OwnNames::default();
    visit(root, &mut |node| {
        track_name(node, source, &mut module_names);
        !FUNCTIONS.contains(&node.kind())
    });
    let context = Context {
        source,
        test_file: is_test_path(path) || source.contains("pytest") || source.contains("unittest"),
        module_names,
    };
    walk(node_scope(root), &context, scan);
}

/// Where a node sits: the class around it, if any, and whether a function encloses it.
#[derive(Clone, Copy)]
struct Scope<'t> {
    node: Node<'t>,
    in_test_case: bool,
    in_function: bool,
}

fn node_scope(node: Node<'_>) -> Scope<'_> {
    Scope {
        node,
        in_test_case: false,
        in_function: false,
    }
}

fn walk(scope: Scope<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let node = scope.node;
    let source = context.source;
    let mut below = scope;
    match node.kind() {
        "decorator" if SKIP_DECORATOR.is_match(node_text(node, source).trim()) => {
            scan.marker(node_start_line(node), source);
            if let Some(parent) = node.parent()
                && field_kind(parent, "definition") == "class_definition"
            {
                scan.skip_range(parent);
            }
        }
        "call" if SKIP_CALLS.contains(&field_text(node, source, "function")) => {
            scan.marker(node_start_line(node), source);
        }
        "raise_statement" if node_text(node, source).contains("SkipTest") => {
            scan.marker(node_start_line(node), source);
        }
        "assignment"
            if field_text(node, source, "left") == "pytestmark"
                && SKIP_MARK.is_match(field_text(node, source, "right")) =>
        {
            scan.marker(node_start_line(node), source);
            let mut top = node;
            while let Some(parent) = top.parent() {
                top = parent;
            }
            scan.skip_range(top);
        }
        "class_definition" => {
            below.in_test_case = field_text(node, source, "superclasses").contains("TestCase");
        }
        "function_definition" => {
            function(scope, context, scan);
            below.in_function = true;
        }
        _ => {}
    }
    for child in children(node) {
        walk(
            Scope {
                node: child,
                ..below
            },
            context,
            scan,
        );
    }
}

fn field_kind<'t>(node: Node<'t>, field: &str) -> &'t str {
    node.child_by_field_name(field)
        .map_or("", |child| child.kind())
}

fn function(scope: Scope<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let node = scope.node;
    let source = context.source;
    let name = field_text(node, source, "name");
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let decorators: Vec<&str> = node
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
        .map_or_default(children)
        .into_iter()
        .filter(|child| child.kind() == "decorator")
        .map(|child| node_text(child, source).trim())
        .collect();
    let fixture = decorators.iter().any(|text| text.contains("fixture"));
    // pytest-bdd runs the steps of a feature file before this body, which is usually empty.
    let runs_scenario = decorators
        .iter()
        .any(|text| text.starts_with("@scenario(") || text.contains(".scenario("));
    let is_test = !scope.in_function
        && !fixture
        && !runs_scenario
        && (scope.in_test_case && name.starts_with("test")
            || context.test_file && is_pytest_name(name));
    let checks = checks(node, body, context);
    if is_test {
        scan.tests.push(TestCase {
            name: name.to_owned(),
            start_line: node_start_line(node),
            end_line: node_end_line(node),
            skipped: decorators.iter().any(|text| SKIP_DECORATOR.is_match(text)),
            empty: children(body).into_iter().all(is_placeholder),
            checks,
        });
    } else {
        scan.helpers.push(Helper {
            name: name.to_owned(),
            checks,
        });
    }
}

/// What a step function checks.
pub(super) fn step_checks(source: &str, function: Node<'_>) -> Option<Checks> {
    let context = Context {
        source,
        test_file: false,
        module_names: OwnNames::default(),
    };
    let body = function.child_by_field_name("body")?;
    Some(checks(function, body, &context))
}

fn is_pytest_name(name: &str) -> bool {
    name.strip_prefix("test").is_some_and(|rest| {
        rest.chars()
            .next()
            .is_none_or(|next| next == '_' || next.is_ascii_uppercase() || next.is_ascii_digit())
    })
}

/// `pass`, `...` or a docstring.
fn is_placeholder(statement: Node<'_>) -> bool {
    match statement.kind() {
        "pass_statement" => true,
        "expression_statement" => children(statement)
            .iter()
            .all(|child| matches!(child.kind(), "string" | "ellipsis" | "concatenated_string")),
        _ => false,
    }
}

fn checks(owner: Node<'_>, body: Node<'_>, context: &Context<'_>) -> Checks {
    let source = context.source;
    let mut checks = Checks::default();
    let mut names = context.module_names.clone();
    visit(body, &mut |node| {
        track_name(node, source, &mut names);
        match node.kind() {
            "assert_statement" => {
                let kind = match children(node).first() {
                    Some(condition) if always_true(*condition, source) => Kind::AlwaysTrue,
                    Some(condition) if searches_own_source(*condition, source, &names) => {
                        Kind::OwnSource
                    }
                    _ => Kind::Real,
                };
                checks.push(kind, node, source);
            }
            "raise_statement" if belongs_to(node, owner, FUNCTIONS) => {
                checks.push(Kind::Real, node, source);
            }
            "return_statement"
                if belongs_to(node, owner, FUNCTIONS)
                    && children(node).iter().all(|value| value.kind() == "none") =>
            {
                checks.plain_return(node);
            }
            "call" => call(node, source, &names, &mut checks),
            _ => {}
        }
        true
    });
    checks
}

/// The called name and, for an attribute, the object it is called on.
fn callee<'t>(call: Node<'t>, source: &'t str) -> Option<(&'t str, Option<Node<'t>>)> {
    let function = call.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some((node_text(function, source), None)),
        "attribute" => Some((
            field_text(function, source, "attribute"),
            function.child_by_field_name("object"),
        )),
        _ => None,
    }
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .map_or_default(children)
        .into_iter()
        .filter(|argument| argument.kind() != "keyword_argument")
        .collect()
}

fn call(node: Node<'_>, source: &str, names: &OwnNames, checks: &mut Checks) {
    let Some((name, receiver)) = callee(node, source) else {
        return;
    };
    let args = arguments(node);
    for argument in &args {
        if argument.kind() == "identifier" {
            checks.call(node_text(*argument, source), node.start_byte(), false);
        }
    }
    let own_receiver =
        receiver.is_none_or(|object| matches!(node_text(object, source), "self" | "cls"));
    if name == "expect" && receiver.is_none() {
        // Playwright: `expect(locator)` checks nothing until a matcher is called on it.
        if node
            .parent()
            .is_some_and(|parent| parent.kind() == "attribute")
        {
            checks.push(Kind::Real, node, source);
        }
    } else if matches!(name, "raises" | "warns" | "deprecated_call" | "fail") {
        checks.push(Kind::Real, node, source);
    } else if name.starts_with("wait_for") && !name.ends_with("_timeout")
        || matches!(name, "until" | "until_not")
    {
        // Playwright and Selenium raise when the awaited state does not come.
        checks.push(Kind::Implicit, node, source);
    } else if let Some(kind) = vacuous_check(name, &args, source, names) {
        checks.push(kind, node, source);
    } else if looks_asserting(name) && !own_receiver {
        checks.push(Kind::Real, node, source);
    } else if own_receiver || receiver.is_some_and(|object| object.kind() == "identifier") {
        checks.call(name, node.start_byte(), looks_asserting(name));
    }
}

/// Whether a `unittest`-style check can never fail, by its arguments.
fn vacuous_check(name: &str, args: &[Node<'_>], source: &str, names: &OwnNames) -> Option<Kind> {
    let first = *args.first()?;
    let always = match name {
        "assertTrue" => always_true(first, source),
        "assertFalse" => always_false(first, source),
        "assertIsNone" => first.kind() == "none",
        _ if EQUALITY_CHECKS.contains(&name) => args
            .get(1)
            .is_some_and(|second| same(first, *second, source)),
        _ => false,
    };
    if always {
        return Some(Kind::AlwaysTrue);
    }
    let own = match name {
        "assertTrue" => searches_own_source(first, source, names),
        "assertIn" => {
            is_literal(first)
                && args
                    .get(1)
                    .is_some_and(|text| own(*text, source, names) == Some(Own::Source))
        }
        _ => false,
    };
    own.then_some(Kind::OwnSource)
}

fn same(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    same_operand(node_text(left, source), node_text(right, source))
}

/// The operator tokens of a comparison.
fn operators(comparison: Node<'_>) -> Vec<&str> {
    let mut cursor = comparison.walk();
    comparison
        .children_by_field_name("operators", &mut cursor)
        .map(|operator| operator.kind())
        .collect()
}

fn always_true(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "true" => true,
        "integer" => node_text(node, source)
            .chars()
            .any(|ch| matches!(ch, '1'..='9')),
        "string" => children(node)
            .iter()
            .any(|part| part.kind() == "string_content"),
        // `assert (x, "message")` tests a tuple, which is true because it is not empty.
        "tuple" | "list" | "dictionary" => !children(node).is_empty(),
        "parenthesized_expression" => children(node)
            .first()
            .is_some_and(|inner| always_true(*inner, source)),
        "not_operator" => node
            .child_by_field_name("argument")
            .is_some_and(|argument| always_false(argument, source)),
        "boolean_operator" => {
            let side = |field| {
                node.child_by_field_name(field)
                    .is_some_and(|side| always_true(side, source))
            };
            if field_text(node, source, "operator") == "or" {
                side("left") || side("right")
            } else {
                side("left") && side("right")
            }
        }
        "comparison_operator" => {
            let operands = children(node);
            matches!(operators(node)[..], ["==" | "is" | "<=" | ">="])
                && matches!(operands[..], [left, right] if same(left, right, source))
        }
        _ => false,
    }
}

fn always_false(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "false" | "none" => true,
        "integer" => node_text(node, source) == "0",
        _ => false,
    }
}

/// A string without interpolation.
fn is_literal(node: Node<'_>) -> bool {
    node.kind() == "string"
        && children(node)
            .iter()
            .all(|part| part.kind() != "interpolation")
}

/// Whether a condition is `"literal" in <this file's own text>`.
fn searches_own_source(node: Node<'_>, source: &str, names: &OwnNames) -> bool {
    match node.kind() {
        "parenthesized_expression" => children(node)
            .first()
            .is_some_and(|inner| searches_own_source(*inner, source, names)),
        "boolean_operator" => ["left", "right"].iter().all(|field| {
            node.child_by_field_name(field)
                .is_some_and(|side| searches_own_source(side, source, names))
        }),
        "comparison_operator" => {
            operators(node) == ["in"]
                && matches!(
                    children(node)[..],
                    [literal, text]
                        if is_literal(literal) && own(text, source, names) == Some(Own::Source)
                )
        }
        _ => false,
    }
}

/// Record what an assignment or `with ... as` binds.
fn track_name(node: Node<'_>, source: &str, names: &mut OwnNames) {
    match node.kind() {
        "assignment" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) && left.kind() == "identifier"
            {
                let value = own(right, source, names);
                names.assign(node_text(left, source), value);
            }
        }
        "as_pattern" => {
            if let (Some(value), Some(alias)) =
                (children(node).first(), node.child_by_field_name("alias"))
            {
                let value = own(*value, source, names);
                names.assign(node_text(alias, source), value);
            }
        }
        _ => {}
    }
}

/// Whether an expression is this file's own path, an open handle on it or its text.
fn own(node: Node<'_>, source: &str, names: &OwnNames) -> Option<Own> {
    match node.kind() {
        "identifier" => match node_text(node, source) {
            "__file__" => Some(Own::Path),
            name => names.get(name),
        },
        "parenthesized_expression" => own(*children(node).first()?, source, names),
        "call" => {
            let (name, receiver) = callee(node, source)?;
            let argument = arguments(node)
                .first()
                .and_then(|argument| own(*argument, source, names));
            let receiver = receiver.and_then(|object| own(object, source, names));
            match (name, argument, receiver) {
                ("Path" | "abspath" | "realpath" | "str", Some(Own::Path), _)
                | ("resolve" | "absolute", _, Some(Own::Path)) => Some(Own::Path),
                ("open", Some(Own::Path), _) | ("open", _, Some(Own::Path)) => Some(Own::Handle),
                ("read", _, Some(Own::Handle))
                | ("read_text" | "read_bytes", _, Some(Own::Path)) => Some(Own::Source),
                ("getsource", _, _) if compact(node_text(node, source)).contains("[__name__]") => {
                    Some(Own::Source)
                }
                _ => None,
            }
        }
        _ => None,
    }
}
