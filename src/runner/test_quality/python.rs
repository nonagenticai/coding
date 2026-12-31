//! Python tests: pytest and unittest.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::{
    Checks, FileScan, Kind, Own, OwnNames, ScenarioFunction, TestCase, children, compact,
    directory, field_text, helper_from, is_test_path, looks_asserting, node_end_line,
    node_start_line, node_text, same_operand, too_deep, visit, visit_own,
};

static SKIP_DECORATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^@(?:pytest\.mark\.(?:skip|skipif|xfail)\b|(?:unittest\.)?(?:skip(?:If|Unless)?|expectedFailure)\b)",
    )
    .expect("python skip decorator")
});
static SKIP_MARK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmark\.(?:skip|skipif|xfail)\b").expect("python skip mark"));

/// An import of a test library, so that `test_*` functions of the file are tests.
static TEST_LIBRARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:import|from)\s+(?:pytest|unittest)\b").expect("python test library")
});

/// A skip that depends on a condition: the test still runs without it.
static SKIP_CONDITION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bskip(?:if|If|Unless)\b").expect("python skip condition"));

const SKIP_CALLS: &[&str] = &[
    "pytest.skip",
    "pytest.xfail",
    "unittest.skipTest",
    "self.skipTest",
];
const FUNCTIONS: &[&str] = &["function_definition", "lambda"];
/// Methods of pytest-check's `check`, which record a failure.
const SOFT_CHECKS: &[&str] = &[
    "equal",
    "not_equal",
    "is_",
    "is_not",
    "is_true",
    "is_false",
    "is_none",
    "is_not_none",
    "is_in",
    "is_not_in",
    "is_instance",
    "is_not_instance",
    "is_nan",
    "is_not_nan",
    "almost_equal",
    "not_almost_equal",
    "greater",
    "greater_equal",
    "less",
    "less_equal",
    "between",
    "between_equal",
];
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
    imports(path, source, root, scan);
    let context = Context {
        source,
        test_file: is_test_path(path) || TEST_LIBRARY.is_match(source),
        module_names,
    };
    // Its own stack: generated code can nest thousands of levels.
    let mut pending = vec![node_scope(root)];
    while let Some(scope) = pending.pop() {
        let below = enter(scope, &context, scan);
        let inside = children(scope.node).into_iter().rev();
        pending.extend(inside.map(|node| Scope { node, ..below }));
    }
}

/// Record the files of this repository that `import a.b` and `from .a import b` may name.
fn imports(path: &str, source: &str, root: Node<'_>, scan: &mut FileScan) {
    visit(root, &mut |node| {
        let clause = node_text(node, source);
        let mut cursor = node.walk();
        let names: Vec<String> = node
            .children_by_field_name("name", &mut cursor)
            .map(|name| match name.kind() {
                "aliased_import" => field_text(name, source, "name"),
                _ => node_text(name, source),
            })
            .map(|name| name.replace('.', "/"))
            .collect();
        match node.kind() {
            "import_statement" => {
                for name in names {
                    scan.import(name, false, clause);
                }
            }
            "import_from_statement" => {
                let module = compact(field_text(node, source, "module_name"));
                let rest = module.trim_start_matches('.');
                let dots = module.len() - rest.len();
                let mut parts: Vec<&str> = Vec::new();
                if dots > 0 {
                    parts.extend(directory(path).split('/').filter(|part| !part.is_empty()));
                    parts.truncate((parts.len() + 1).saturating_sub(dots));
                }
                parts.extend(rest.split('.').filter(|part| !part.is_empty()));
                let base = parts.join("/");
                for name in names {
                    scan.import(format!("{base}/{name}"), dots > 0, clause);
                }
                scan.import(base, dots > 0, clause);
            }
            _ => {}
        }
        true
    });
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

/// Read one node; the result is the scope of the nodes below it.
fn enter<'t>(scope: Scope<'t>, context: &Context<'_>, scan: &mut FileScan) -> Scope<'t> {
    let node = scope.node;
    let source = context.source;
    let mut below = scope;
    match node.kind() {
        "decorator" if SKIP_DECORATOR.is_match(node_text(node, source).trim()) => {
            let conditional = skips_on_condition(node_text(node, source));
            scan.skip(node_start_line(node), source, conditional);
            if !conditional
                && let Some(parent) = node.parent()
                && field_kind(parent, "definition") == "class_definition"
            {
                scan.skip_range(parent);
            }
        }
        "call" if SKIP_CALLS.contains(&field_text(node, source, "function")) => {
            let conditional = !node.parent().is_some_and(is_top_level);
            scan.skip(node_start_line(node), source, conditional);
        }
        "raise_statement" if node_text(node, source).contains("SkipTest") => {
            scan.skip(node_start_line(node), source, !is_top_level(node));
        }
        "assignment"
            if field_text(node, source, "left") == "pytestmark"
                && SKIP_MARK.is_match(field_text(node, source, "right")) =>
        {
            let conditional = skips_on_condition(field_text(node, source, "right"));
            scan.skip(node_start_line(node), source, conditional);
            if !conditional {
                let mut top = node;
                while let Some(parent) = top.parent() {
                    top = parent;
                }
                scan.skip_range(top);
            }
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
    below
}

/// Whether a skip decorator or mark takes a condition.
fn skips_on_condition(text: &str) -> bool {
    SKIP_CONDITION.is_match(text)
}

/// Whether a statement runs whenever its function does.
fn is_top_level(statement: Node<'_>) -> bool {
    statement
        .parent()
        .and_then(|block| block.parent())
        .is_some_and(|owner| owner.kind() == "function_definition")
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
    let scenario = decorators
        .iter()
        .find(|text| text.starts_with("@scenario(") || text.contains(".scenario("));
    if let Some(decorator) = scenario {
        scan.scenarios.push(ScenarioFunction {
            line: node_start_line(node),
            feature: decorator
                .split(['"', '\''])
                .find(|text| text.ends_with(".feature"))
                .map(str::to_owned),
        });
    }
    let is_test = !scope.in_function
        && !fixture
        && scenario.is_none()
        && (scope.in_test_case && name.starts_with("test")
            || context.test_file && is_pytest_name(name));
    let checks = checks(body, context);
    if is_test {
        scan.tests.push(TestCase {
            name: name.to_owned(),
            start_line: node_start_line(node),
            end_line: node_end_line(node),
            skipped: decorators
                .iter()
                .any(|text| SKIP_DECORATOR.is_match(text) && !skips_on_condition(text)),
            empty: children(body).into_iter().all(is_placeholder),
            checks,
        });
    } else {
        scan.helpers.push(helper_from(name, body, source, checks));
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
    Some(checks(body, &context))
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

fn checks(body: Node<'_>, context: &Context<'_>) -> Checks {
    let source = context.source;
    let mut checks = Checks::default();
    let mut names = context.module_names.clone();
    visit_own(body, FUNCTIONS, &mut |node, own| {
        track_name(node, source, &mut names);
        match node.kind() {
            "assert_statement" => {
                let kind = match children(node).first() {
                    Some(condition) if too_deep(*condition) => Kind::Real,
                    Some(condition) if always_true(*condition, source) => Kind::AlwaysTrue,
                    Some(condition) if searches_own_source(*condition, source, &names) => {
                        Kind::OwnSource
                    }
                    _ => Kind::Real,
                };
                checks.push(kind, node, source);
            }
            "raise_statement" if own => {
                checks.push(Kind::Real, node, source);
            }
            "return_statement"
                if own && children(node).iter().all(|value| value.kind() == "none") =>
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
    let soft_check = SOFT_CHECKS.contains(&name)
        && receiver.is_some_and(|object| node_text(object, source) == "check");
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
    } else if matches!(name, "raises" | "warns" | "deprecated_call" | "fail") || soft_check {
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
    } else if own_receiver {
        checks.call(name, node.start_byte(), looks_asserting(name));
    } else {
        checks.member(name, node.start_byte(), false);
    }
}

/// Whether a `unittest`-style check can never fail, by its arguments.
fn vacuous_check(name: &str, args: &[Node<'_>], source: &str, names: &OwnNames) -> Option<Kind> {
    let first = *args.first().filter(|first| !too_deep(**first))?;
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
                && args.get(1).is_some_and(|text| {
                    !too_deep(*text) && own(*text, source, names) == Some(Own::Source)
                })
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
                && !too_deep(right)
            {
                let value = own(right, source, names);
                names.assign(node_text(left, source), value);
            }
        }
        "as_pattern" => {
            if let (Some(value), Some(alias)) =
                (children(node).first(), node.child_by_field_name("alias"))
                && !too_deep(*value)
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
