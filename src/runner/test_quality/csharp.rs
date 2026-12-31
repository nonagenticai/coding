//! C# tests: `xUnit`, `NUnit`, `MSTest`, `FluentAssertions`, Shouldly and Moq.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::{
    Checks, FileScan, Kind, TestCase, belongs_to, children, field_text, helper_from,
    looks_asserting, node_end_line, node_start_line, node_text, same_operand, starts_with_word,
    visit,
};

/// A named attribute argument that skips the test: `[Fact(Skip = "reason")]`.
static SKIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:Skip|Ignore|IgnoreReason)\s*=").expect("csharp skip argument")
});
/// xUnit 3 arguments that make the skip depend on a condition.
static SKIP_CONDITION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bSkip(?:Unless|When)\s*=").expect("csharp skip condition"));
static EXPECTED_RESULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bExpectedResult\s*=").expect("csharp expected result"));

const FUNCTIONS: &[&str] = &[
    "lambda_expression",
    "anonymous_method_expression",
    "local_function_statement",
];
const TEST_ATTRIBUTES: &[&str] = &[
    "Fact",
    "Theory",
    "Test",
    "TestCase",
    "TestCaseSource",
    "TestMethod",
    "DataTestMethod",
];
const EQUALITY_CHECKS: &[&str] = &["Equal", "AreEqual", "Same", "AreSame", "StrictEqual"];

pub(super) fn scan(source: &str, root: Node<'_>, scan: &mut FileScan) {
    visit(root, &mut |node| {
        if matches!(
            node.kind(),
            "method_declaration" | "local_function_statement"
        ) {
            method(node, source, scan);
        }
        true
    });
}

fn method(node: Node<'_>, source: &str, scan: &mut FileScan) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let name = field_text(node, source, "name").to_owned();
    let mut checks = checks(node, body, source);
    let mut is_test = false;
    let mut skipped = false;
    let attributes = children(node)
        .into_iter()
        .filter(|child| child.kind() == "attribute_list")
        .flat_map(children)
        .filter(|child| child.kind() == "attribute");
    for attribute in attributes {
        let line = node_start_line(attribute);
        let attribute_name = field_text(attribute, source, "name");
        let attribute_name = attribute_name.rsplit('.').next().unwrap_or(attribute_name);
        let arguments = children(attribute)
            .into_iter()
            .find(|child| child.kind() == "attribute_argument_list")
            .map_or("", |list| node_text(list, source));
        is_test |= TEST_ATTRIBUTES.contains(&attribute_name);
        if attribute_name == "ExpectedException" || EXPECTED_RESULT.is_match(arguments) {
            checks.declared(line);
        }
        if attribute_name == "Ignore" || SKIP.is_match(arguments) {
            let conditional = SKIP_CONDITION.is_match(arguments);
            skipped |= !conditional;
            scan.skip(line, source, conditional);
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
            empty: body.kind() == "block" && children(body).is_empty(),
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
            "invocation_expression" => call(node, source, &mut checks),
            "throw_statement" | "throw_expression" if belongs_to(node, owner, FUNCTIONS) => {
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

fn arguments<'a>(call: Node<'_>, source: &'a str) -> Vec<&'a str> {
    call.child_by_field_name("arguments")
        .map_or_default(children)
        .into_iter()
        .map(|argument| node_text(argument, source).trim())
        .collect()
}

/// The member called on `call`'s result: its name and invocation.
fn next_call<'t, 'a>(call: Node<'t>, source: &'a str) -> Option<(&'a str, Node<'t>)> {
    let member = call
        .parent()
        .filter(|parent| parent.kind() == "member_access_expression")?;
    let invocation = member
        .parent()
        .filter(|parent| parent.kind() == "invocation_expression")?;
    Some((field_text(member, source, "name"), invocation))
}

fn call(node: Node<'_>, source: &str, checks: &mut Checks) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let args = arguments(node, source);
    let text = |index: usize| args.get(index).copied().unwrap_or("");
    let push = |checks: &mut Checks, always: bool| {
        let kind = if always { Kind::AlwaysTrue } else { Kind::Real };
        checks.push(kind, node, source);
    };
    // `value?.Should()` has a binding where `value.Should()` has a member access.
    if !matches!(
        function.kind(),
        "member_access_expression" | "member_binding_expression"
    ) {
        let name = node_text(function, source);
        let name = name.split('<').next().unwrap_or(name);
        if name == "Expect" {
            // Playwright: `Expect(page)` checks nothing until a matcher is called on it.
            if next_call(node, source).is_some() {
                push(checks, false);
            }
        } else {
            checks.call(name, node.start_byte(), looks_asserting(name));
        }
        return;
    }
    let name = field_text(function, source, "name");
    let name = name.split('<').next().unwrap_or(name);
    let object = field_text(function, source, "expression");
    if object.ends_with("Assert") {
        let always = match name {
            "True" | "IsTrue" => is_true(text(0)),
            "That" => is_true(text(0)) && matches!(text(1), "" | "Is.True"),
            "False" | "IsFalse" => text(0) == "false",
            "Null" | "IsNull" => text(0) == "null",
            _ => EQUALITY_CHECKS.contains(&name) && same_operand(text(0), text(1)),
        };
        push(checks, always);
    } else if name == "Should" {
        // FluentAssertions: `x.Should()` checks nothing until a matcher is called on it.
        if let Some((matcher, invocation)) = next_call(node, source) {
            let expected = arguments(invocation, source);
            let expected = expected.first().copied().unwrap_or("");
            push(
                checks,
                match matcher {
                    "BeTrue" => is_true(object),
                    "BeFalse" => object == "false",
                    "Be" | "BeEquivalentTo" | "BeSameAs" => same_operand(object, expected),
                    _ => false,
                },
            );
        }
    } else if looks_asserting(name)
        // Shouldly's `Should.Throw(...)`, NSubstitute, FakeItEasy's `MustHaveHappened`, bUnit.
        || matches!(object, "Should" | "Received")
        || name.starts_with("Received")
        || name.starts_with("DidNotReceive")
        || starts_with_word(name, &["must"])
        || name == "MarkupMatches"
    {
        push(checks, false);
    } else if name == "EnsureSuccessStatusCode" {
        checks.push(Kind::Implicit, node, source);
    } else if matches!(object, "this" | "base") {
        checks.call(name, node.start_byte(), false);
    } else {
        checks.member(name, node.start_byte(), false);
    }
}

fn is_true(text: &str) -> bool {
    text == "true"
        || text.split_once("==").is_some_and(|(left, right)| {
            !left.contains(['&', '|', '"']) && same_operand(left, right)
        })
}
