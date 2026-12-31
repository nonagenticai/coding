//! Java tests: `JUnit` 4 and 5, `AssertJ`, Hamcrest and Mockito.

use tree_sitter::Node;

use super::{
    Checks, FileScan, Kind, TestCase, belongs_to, children, field_text, helper_from,
    looks_asserting, node_end_line, node_start_line, node_text, same_operand, too_deep, visit,
};

const FUNCTIONS: &[&str] = &[
    "lambda_expression",
    "method_declaration",
    "constructor_declaration",
];
const TEST_ANNOTATIONS: &[&str] = &[
    "Test",
    "ParameterizedTest",
    "RepeatedTest",
    "TestFactory",
    "TestTemplate",
    "Property",
];
const EQUALITY_CHECKS: &[&str] = &[
    "assertEquals",
    "assertSame",
    "assertArrayEquals",
    "assertIterableEquals",
];

/// REST Assured checks, which follow `.then()`.
const RESPONSE_CHECKS: &[&str] = &[
    "statusCode",
    "statusLine",
    "body",
    "header",
    "headers",
    "contentType",
    "cookie",
    "cookies",
    "time",
    "spec",
];

pub(super) fn scan(source: &str, root: Node<'_>, scan: &mut FileScan) {
    visit(root, &mut |node| {
        match node.kind() {
            "method_declaration" => method(node, source, scan),
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                for annotation in annotations(node) {
                    if disables(annotation, source) {
                        scan.marker(node_start_line(annotation), source);
                        scan.skip_range(node);
                    }
                }
            }
            _ => {}
        }
        true
    });
}

fn annotations(declaration: Node<'_>) -> Vec<Node<'_>> {
    children(declaration)
        .into_iter()
        .flat_map(|child| match child.kind() {
            "modifiers" => children(child),
            _ => vec![child],
        })
        .filter(|child| matches!(child.kind(), "annotation" | "marker_annotation"))
        .collect()
}

fn annotation_name<'a>(annotation: Node<'_>, source: &'a str) -> &'a str {
    let name = field_text(annotation, source, "name");
    name.rsplit('.').next().unwrap_or(name)
}

fn disables(annotation: Node<'_>, source: &str) -> bool {
    matches!(annotation_name(annotation, source), "Disabled" | "Ignore")
}

fn method(node: Node<'_>, source: &str, scan: &mut FileScan) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let name = field_text(node, source, "name").to_owned();
    let mut checks = checks(node, body, source);
    let mut is_test = false;
    let mut skipped = false;
    for annotation in annotations(node) {
        let line = node_start_line(annotation);
        if disables(annotation, source) {
            skipped = true;
            scan.marker(line, source);
        }
        if TEST_ANNOTATIONS.contains(&annotation_name(annotation, source)) {
            is_test = true;
            // JUnit 4: `@Test(expected = SomeException.class)`.
            if field_text(annotation, source, "arguments").contains("expected") {
                checks.declared(line);
            }
        }
    }
    if is_test {
        scan.tests.push(TestCase {
            name,
            start_line: node
                .child_by_field_name("name")
                .map_or_else(|| node_start_line(node), node_start_line),
            end_line: node_end_line(node),
            skipped,
            empty: children(body).is_empty(),
            checks,
        });
    } else {
        scan.helpers.push(helper_from(&name, body, source, checks));
    }
}

fn checks(owner: Node<'_>, body: Node<'_>, source: &str) -> Checks {
    let mut checks = Checks::default();
    visit(body, &mut |node| {
        match node.kind() {
            "method_invocation" => call(node, source, &mut checks),
            "assert_statement" => {
                let always = children(node)
                    .first()
                    .is_some_and(|condition| is_true(*condition, source));
                checks.push(kind(always), node, source);
            }
            "throw_statement" if belongs_to(node, owner, FUNCTIONS) => {
                checks.push(Kind::Real, node, source);
            }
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

fn kind(always: bool) -> Kind {
    if always { Kind::AlwaysTrue } else { Kind::Real }
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .map_or_default(children)
}

fn call(node: Node<'_>, source: &str, checks: &mut Checks) {
    let name = field_text(node, source, "name");
    let args = arguments(node);
    let text = |index: usize| args.get(index).map_or("", |node| node_text(*node, source));
    if name == "assertThat" {
        if let Some(always) = fluent(node, &args, source) {
            checks.push(kind(always), node, source);
        }
        return;
    }
    let always = match name {
        "assertTrue" => args.iter().any(|argument| is_true(*argument, source)),
        "assertFalse" => args
            .iter()
            .any(|argument| node_text(*argument, source) == "false"),
        "assertNull" => text(0) == "null",
        _ => EQUALITY_CHECKS.contains(&name) && same_operand(text(0), text(1)),
    };
    let object = field_text(node, source, "object");
    if always {
        checks.push(Kind::AlwaysTrue, node, source);
    } else if matches!(name, "fail" | "untilAsserted" | "until") || checks_fluently(name, object) {
        checks.push(Kind::Real, node, source);
    } else if object.is_empty() || object == "this" {
        checks.call(name, node.start_byte(), looks_asserting(name));
    } else if looks_asserting(name) {
        checks.push(Kind::Real, node, source);
    } else {
        checks.member(name, node.start_byte(), false);
    }
}

/// Whether `object.name(...)` is a check of a fluent library: `MockMvc`'s `andExpect`, REST
/// Assured after `then()`, `BDDAssertions`' `then(value).isEqualTo(...)` or `ArchUnit`'s `check`.
fn checks_fluently(name: &str, object: &str) -> bool {
    name.starts_with("andExpect")
        || RESPONSE_CHECKS.contains(&name) && object.contains(".then()")
        || object.starts_with("then(")
            && ["is", "has", "contains", "starts", "ends", "does"]
                .iter()
                .any(|word| name.starts_with(word))
        || name == "check" && (object.contains("should") || object.contains("rule"))
}

/// `assertThat(...)`: `None` when nothing is checked, else whether the check is always true.
fn fluent(node: Node<'_>, args: &[Node<'_>], source: &str) -> Option<bool> {
    // Hamcrest passes the matcher as an argument.
    if args.len() > 1 {
        return Some(args.len() == 2 && is_true(args[1], source));
    }
    let value = args.first()?;
    let mut current = node;
    loop {
        let parent = current.parent()?;
        if parent.kind() != "method_invocation"
            || parent.child_by_field_name("object") != Some(current)
        {
            return None;
        }
        current = parent;
        match field_text(parent, source, "name") {
            "as" | "describedAs" | "withFailMessage" | "overridingErrorMessage" => {}
            "isTrue" => return Some(is_true(*value, source)),
            "isFalse" => return Some(node_text(*value, source) == "false"),
            "isNull" => return Some(node_text(*value, source) == "null"),
            "isEqualTo" | "isSameAs" => {
                return Some(arguments(parent).first().is_some_and(|expected| {
                    same_operand(node_text(*value, source), node_text(*expected, source))
                }));
            }
            _ => return Some(false),
        }
    }
}

fn is_true(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "parenthesized_expression" if too_deep(node) => false,
        "true" => true,
        "parenthesized_expression" => children(node)
            .first()
            .is_some_and(|inner| is_true(*inner, source)),
        "binary_expression" => {
            field_text(node, source, "operator") == "=="
                && same_operand(
                    field_text(node, source, "left"),
                    field_text(node, source, "right"),
                )
        }
        _ => false,
    }
}
