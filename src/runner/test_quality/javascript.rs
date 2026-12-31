//! JavaScript and TypeScript tests: Vitest, Jest, Playwright, Bun, `node:test`, Mocha and Cypress.

use std::collections::HashSet;

use tree_sitter::Node;

use super::{
    Checks, FileScan, Kind, Own, OwnNames, TestCase, children, compact, field_text, helper_from,
    looks_asserting, node_end_line, node_start_line, node_text, path_stem, resolve_beside,
    same_operand, source_lang, starts_with_word, too_deep, visit, visit_own,
};

const FUNCTIONS: &[&str] = &[
    "arrow_function",
    "function_expression",
    "function_declaration",
    "generator_function",
    "generator_function_declaration",
    "method_definition",
];
const EQUALITY_MATCHERS: &[&str] = &[
    "toBe",
    "toEqual",
    "toStrictEqual",
    "toMatchObject",
    "equal",
    "equals",
    "eq",
    "eql",
    "eqls",
    "strictEqual",
    "deepEqual",
    "deepStrictEqual",
];
/// Equality by identity: two object literals are never identical.
const IDENTITY_MATCHERS: &[&str] = &["toBe", "equal", "equals", "eq", "strictEqual"];
/// Words of a chai chain that check nothing by themselves. Any other property at the end of
/// such a chain is a check: `.to.be.true`, `.to.have.been.calledTwice`.
const CHAIN_WORDS: &[&str] = &[
    "to",
    "be",
    "been",
    "is",
    "that",
    "which",
    "and",
    "has",
    "have",
    "with",
    "at",
    "of",
    "same",
    "but",
    "does",
    "still",
    "also",
    "not",
    "deep",
    "nested",
    "own",
    "ordered",
    "any",
    "all",
    "a",
    "an",
    "include",
    "includes",
    "contain",
    "contains",
    "eventually",
    "itself",
];
/// Calls that make a fake: what the function inside does is the test's setup.
const MOCK_CALLS: &[&str] = &[
    "fn",
    "mockImplementation",
    "mockImplementationOnce",
    "stub",
    "fake",
];
const MAX_NESTED_CALLS: usize = 8;
/// `node:assert` functions that are often imported by name.
const NODE_ASSERTS: &[&str] = &[
    "strictEqual",
    "notStrictEqual",
    "deepStrictEqual",
    "notDeepStrictEqual",
    "deepEqual",
    "notDeepEqual",
    "equal",
    "notEqual",
    "throws",
    "doesNotThrow",
    "rejects",
    "doesNotReject",
    "ifError",
    "fail",
];
/// Checks on the test handle of ava, tap and `node:test`.
const HANDLE_CHECKS: &[&str] = &[
    "is",
    "not",
    "true",
    "false",
    "truthy",
    "falsy",
    "pass",
    "ok",
    "notOk",
    "equal",
    "notEqual",
    "same",
    "strictSame",
    "match",
    "regex",
    "like",
    "snapshot",
    "throws",
    "throwsAsync",
    "deepEqual",
    "notDeepEqual",
    "rejects",
];

/// How the matchers of Jest, Vitest and Playwright start.
const MATCHERS: &[&str] = &[
    "toBe",
    "toContain",
    "toEqual",
    "toHave",
    "toMatch",
    "toPass",
    "toReturn",
    "toSatisfy",
    "toStrictEqual",
    "toThrow",
];

struct Context<'a> {
    path: &'a str,
    source: &'a str,
    module_names: OwnNames,
    /// See [`expect_names`].
    expects: &'a HashSet<&'a str>,
}

pub(super) fn scan(path: &str, source: &str, root: Node<'_>, scan: &mut FileScan) {
    let expects = expect_names(source, root);
    let mut context = Context {
        path,
        source,
        module_names: OwnNames::default(),
        expects: &expects,
    };
    let mut names = OwnNames::default();
    visit(root, &mut |node| {
        track_name(node, &context, &mut names);
        !FUNCTIONS.contains(&node.kind())
    });
    context.module_names = names;
    visit(root, &mut |node| {
        match node.kind() {
            "call_expression" => test_call(node, &context, scan),
            "function_declaration" | "generator_function_declaration" | "method_definition" => {
                helper(field_text(node, source, "name"), node, &context, scan);
            }
            "variable_declarator" => {
                required(node, &context, scan);
                named_function(node, "name", "value", &context, scan);
            }
            "import_statement" | "export_statement" => {
                let file = field_text(node, source, "source");
                import(file, node_text(node, source), &context, scan);
            }
            "pair" => named_function(node, "key", "value", &context, scan),
            "field_definition" => named_function(node, "property", "value", &context, scan),
            "public_field_definition" => named_function(node, "name", "value", &context, scan),
            _ => {}
        }
        true
    });
}

fn named_function(
    node: Node<'_>,
    name: &str,
    value: &str,
    context: &Context<'_>,
    scan: &mut FileScan,
) {
    let Some(value) = node.child_by_field_name(value) else {
        return;
    };
    let fakes = value.kind() == "call_expression"
        && value.child_by_field_name("function").is_some_and(|made| {
            let made = node_text(made, context.source);
            MOCK_CALLS.contains(&made.rsplit('.').next().unwrap_or(made))
        });
    if let Some(function) = find_callback(value, 0).filter(|_| !fakes) {
        helper(
            field_text(node, context.source, name),
            function,
            context,
            scan,
        );
    }
}

fn helper(name: &str, function: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    if let Some(body) = function.child_by_field_name("body") {
        let checks = checks(function, context);
        scan.helpers
            .push(helper_from(name, body, context.source, checks));
    }
}

/// `const { check } = require('./checks')`, also with `await import(...)`.
fn required(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let value = field_text(node, context.source, "value");
    let file = ["require(", "await import(", "(await import("]
        .iter()
        .find_map(|call| value.strip_prefix(call))
        .and_then(|rest| rest.split(')').next());
    if let Some(file) = file {
        import(file, node_text(node, context.source), context, scan);
    }
}

/// Record the file of this repository that a module name stands for: a relative path, or one
/// behind an alias such as `$lib/` and `@/`.
fn import(file: &str, clause: &str, context: &Context<'_>, scan: &mut FileScan) {
    let file = file.trim_matches(['\'', '"']);
    let stem = if source_lang(file).is_some() {
        path_stem(file)
    } else {
        file
    };
    if stem.starts_with('.') {
        if let Some(stem) = resolve_beside(context.path, stem) {
            scan.import(stem, true, clause);
        }
    } else if stem.starts_with(['$', '@', '~', '#'])
        && let Some((alias, rest)) = stem.split_once('/')
        // `@scope/package` is a published package; an alias is a lone sign or a `$name`.
        && (alias.len() == 1 || !alias.starts_with('@'))
    {
        scan.import(rest.to_owned(), false, clause);
    }
}

// ── Finding tests ───────────────────────────────────────────────────────────────────────────

/// The dotted name of an expression, looking through TypeScript's `!` and parentheses.
fn chain<'a>(node: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    let mut parts = Vec::new();
    let mut node = node;
    loop {
        node = match node.kind() {
            "identifier" | "this" => {
                parts.push(node_text(node, source));
                parts.reverse();
                return Some(parts);
            }
            "member_expression" => {
                parts.push(field_text(node, source, "property"));
                node.child_by_field_name("object")?
            }
            "non_null_expression" | "parenthesized_expression" => *children(node).first()?,
            _ => return None,
        };
    }
}

fn function_chain<'a>(call: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    chain(call.child_by_field_name("function")?, source)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Test,
    SkippedTest,
    SkippedSuite,
    Other,
}

fn role(parts: &[&str]) -> Role {
    let base = parts.first().copied().unwrap_or("");
    let last = parts.last().copied().unwrap_or("");
    let suite = matches!(base, "describe" | "suite" | "context") || parts.contains(&"describe");
    if matches!(base, "xdescribe" | "xcontext" | "xsuite") {
        return Role::SkippedSuite;
    }
    if matches!(base, "xit" | "xtest") {
        return Role::SkippedTest;
    }
    if !suite && !matches!(base, "test" | "it" | "Deno" | "fc") {
        return Role::Other;
    }
    if parts
        .iter()
        .any(|part| matches!(*part, "skip" | "todo" | "fixme"))
    {
        return if suite {
            Role::SkippedSuite
        } else {
            Role::SkippedTest
        };
    }
    let is_test = matches!(
        last,
        "test"
            | "it"
            | "only"
            | "concurrent"
            | "sequential"
            | "fails"
            | "each"
            | "for"
            | "prop"
            | "skipIf"
            | "runIf"
    );
    if is_test && !suite {
        Role::Test
    } else {
        Role::Other
    }
}

/// The dotted name of a test call, `test(...)` or the inner call of `test.each(table)(...)`, and
/// whether it is such an inner call by its name.
fn test_chain<'a>(call: Node<'_>, source: &'a str) -> Option<(Vec<&'a str>, bool)> {
    let mut function = call.child_by_field_name("function")?;
    let mut calls = 0;
    while function.kind() == "call_expression" && calls < MAX_NESTED_CALLS {
        function = function.child_by_field_name("function")?;
        calls += 1;
    }
    let parts = chain(function, source)?;
    let builds = parts
        .last()
        .is_some_and(|last| matches!(*last, "each" | "for" | "prop" | "skipIf" | "runIf"));
    (calls == 0 || builds).then_some((parts, builds))
}

fn test_call(node: Node<'_>, context: &Context<'_>, scan: &mut FileScan) {
    let source = context.source;
    let Some((parts, builds)) = test_chain(node, source) else {
        return;
    };
    // `test.each(table)` alone defines no test; the call around it does.
    let is_inner = || {
        node.parent().is_some_and(|parent| {
            parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node)
        })
    };
    let role = role(&parts);
    if role == Role::Other || builds && is_inner() {
        return;
    }
    match role {
        Role::Other => {}
        Role::SkippedTest => {
            // Playwright: `test.skip(condition, 'reason')` inside a test.
            let conditional = arguments(node).first().is_some_and(|first| {
                !matches!(first.kind(), "string" | "template_string")
                    && find_callback(*first, 0).is_none()
            });
            scan.skip(node_start_line(node), source, conditional);
        }
        Role::SkippedSuite => {
            scan.marker(node_start_line(node), source);
            scan.skip_range(node);
        }
        Role::Test => {
            let arguments = arguments(node);
            let title = arguments
                .iter()
                .find(|argument| matches!(argument.kind(), "string" | "template_string"));
            let Some(callback) = arguments
                .iter()
                .find_map(|argument| find_callback(*argument, 0))
            else {
                return;
            };
            let empty = callback.child_by_field_name("body").is_some_and(|body| {
                body.kind() == "statement_block"
                    && children(body)
                        .iter()
                        .all(|statement| statement.kind() == "empty_statement")
            });
            scan.tests.push(TestCase {
                name: title.map_or_else(
                    || "<anonymous>".to_owned(),
                    |title| {
                        node_text(*title, source)
                            .trim_matches(['\'', '"', '`'])
                            .to_owned()
                    },
                ),
                start_line: node_start_line(node),
                end_line: node_end_line(callback),
                skipped: false,
                empty,
                checks: checks(callback, context),
            });
        }
    }
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .filter(|arguments| arguments.kind() == "arguments")
        .map_or_default(children)
}

/// The function in an argument, also inside a cast or a wrapper call such as `withDb(async ...)`.
fn find_callback(node: Node<'_>, depth: usize) -> Option<Node<'_>> {
    let node = strip(node);
    match node.kind() {
        "arrow_function" | "function_expression" | "generator_function" => Some(node),
        "call_expression" if depth < MAX_NESTED_CALLS => arguments(node)
            .into_iter()
            .find_map(|argument| find_callback(argument, depth + 1)),
        _ => None,
    }
}

/// `node` without parentheses and TypeScript's `as`, `satisfies` and `!`.
fn strip(node: Node<'_>) -> Node<'_> {
    let mut node = node;
    while matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) && let Some(inner) = children(node).first()
    {
        node = *inner;
    }
    node
}

/// What a step handler checks; `None` when it is not a function written in place.
pub(super) fn step_checks(
    path: &str,
    source: &str,
    handler: Node<'_>,
    expects: &HashSet<&str>,
) -> Option<Checks> {
    let function = if handler.kind() == "method_definition" {
        handler
    } else {
        find_callback(handler, 0)?
    };
    let context = Context {
        path,
        source,
        module_names: OwnNames::default(),
        expects,
    };
    Some(checks(function, &context))
}

// ── `expect` under another name ─────────────────────────────────────────────────────────────

/// The names a file has for `expect`: also a renamed import, `expect.configure(..)` and
/// `expect.extend(..)`.
pub(super) fn expect_names<'a>(source: &'a str, root: Node<'_>) -> HashSet<&'a str> {
    let mut names = HashSet::from(["expect"]);
    if !source.contains("expect") {
        return names;
    }
    visit(root, &mut |node| {
        match node.kind() {
            "import_specifier" if names.contains(field_text(node, source, "name")) => {
                names.insert(field_text(node, source, "alias"));
            }
            "variable_declarator" => {
                if let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) && name.kind() == "identifier"
                    && makes_expect(strip(value), source, &names)
                {
                    names.insert(node_text(name, source));
                }
            }
            // `const { expect: baseExpect } = require('@playwright/test')`.
            "pair_pattern" if field_text(node, source, "key") == "expect" => {
                names.insert(field_text(node, source, "value"));
            }
            _ => {}
        }
        true
    });
    // An import without another name.
    names.remove("");
    names
}

fn makes_expect(value: Node<'_>, source: &str, names: &HashSet<&str>) -> bool {
    if value.kind() != "call_expression" {
        return chain(value, source).is_some_and(|parts| match parts[..] {
            [name] => names.contains(name),
            [.., last] => last == "expect",
            [] => false,
        });
    }
    function_chain(value, source).is_some_and(|parts| match parts[..] {
        [name, "configure" | "extend"] => names.contains(name),
        [.., "mergeExpects"] => true,
        _ => false,
    })
}

/// Whether a matcher follows a call: `soon(total).toBe(3)`. That is an `expect` of another
/// module, whatever its name.
fn matcher_follows(call: Node<'_>, name: &str, source: &str) -> bool {
    let after = |text: &str, word: &str| {
        text.trim_start()
            .strip_prefix(word)
            .map(|rest| text.len() - rest.len())
    };
    let mut rest = source.get(call.end_byte()..).unwrap_or("");
    let Some(dot) = after(rest, ".") else {
        return false;
    };
    rest = rest[dot..].trim_start();
    while let Some(end) = ["not", "resolves", "rejects"].iter().find_map(|word| {
        let modifier = after(rest, word)?;
        Some(modifier + after(&rest[modifier..], ".")?)
    }) {
        rest = rest[end..].trim_start();
    }
    let end = rest
        .find(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .unwrap_or(rest.len());
    let matcher = &rest[..end];
    rest[end..].trim_start().starts_with('(')
        && (starts_with_word(matcher, MATCHERS)
            || name.to_ascii_lowercase().contains("expect") && starts_with_word(matcher, &["to"]))
}

// ── Classifying checks ──────────────────────────────────────────────────────────────────────

fn checks(callback: Node<'_>, context: &Context<'_>) -> Checks {
    let source = context.source;
    let mut checks = Checks::default();
    let mut names = context.module_names.clone();
    let done = callback
        .child_by_field_name("parameters")
        .or_else(|| callback.child_by_field_name("parameter"))
        .is_some_and(|parameters| node_text(parameters, source).contains("done"));
    let Some(body) = callback.child_by_field_name("body") else {
        return checks;
    };
    visit_own(body, FUNCTIONS, &mut |node, own| {
        track_name(node, context, &mut names);
        match node.kind() {
            "call_expression" => call(node, context, &names, &mut checks),
            "member_expression" if field_text(node, source, "property") == "should" => {
                checks.push(Kind::Real, node, source);
            }
            // A throw inside a nested function is usually a mock, not a check.
            "throw_statement" if own => {
                checks.push(Kind::Real, node, source);
            }
            "return_statement"
                if own
                    && children(node)
                        .iter()
                        .all(|value| matches!(node_text(*value, source), "undefined" | "null")) =>
            {
                checks.plain_return(node);
            }
            "identifier" if done && node_text(node, source) == "done" => {
                // A callback-style test fails when `done` is never reached.
                checks.push(Kind::Implicit, node, source);
            }
            _ => {}
        }
        true
    });
    checks
}

fn call(node: Node<'_>, context: &Context<'_>, names: &OwnNames, checks: &mut Checks) {
    let source = context.source;
    let args = arguments(node);
    for argument in &args {
        if argument.kind() == "identifier" {
            checks.call(node_text(*argument, source), node.start_byte(), false);
        }
    }
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let configured =
        function.kind() == "call_expression" && makes_expect(function, source, context.expects);
    let mut parts = chain(function, source).unwrap_or_default();
    if let Some(first) = parts.first_mut()
        && context.expects.contains(&**first)
    {
        *first = "expect";
    }
    if configured
        || !args.is_empty() && matcher_follows(node, parts.last().copied().unwrap_or(""), source)
        || matches!(
            parts[..],
            ["expect"] | ["expect", "soft" | "poll" | "element"]
        )
    {
        expect(node, &parts, context, names, checks);
        return;
    }
    let last = match parts.last() {
        Some(last) => *last,
        None => field_text(function, source, "property"),
    };
    match parts[..] {
        ["expect", "assertions"] => {
            if args
                .first()
                .is_some_and(|count| node_text(*count, source) != "0")
            {
                checks.push(Kind::Real, node, source);
            }
        }
        ["expect", "hasAssertions" | "unreachable" | "fail"] => {
            checks.push(Kind::Real, node, source);
        }
        // `expect.any(...)`, `expect.extend(...)` and similar build values; they check nothing.
        // `require(...)` loads a module.
        ["expect", ..] | ["require"] => {}
        [name] if NODE_ASSERTS.contains(&name) => {
            node_assert(node, name, &args, context, names, checks);
        }
        _ if parts.contains(&"assert") => node_assert(node, last, &args, context, names, checks),
        ["t", name] if HANDLE_CHECKS.contains(&name) => checks.push(Kind::Real, node, source),
        ["cy", "contains"] => checks.push(Kind::Real, node, source),
        // Testing Library throws when the element is missing. Playwright's `page.getByText` does not.
        [name] | ["screen", name] if is_query(name) => {
            checks.push(Kind::Implicit, node, source);
        }
        [object, name] if is_query(name) && names.get(object) == Some(Own::Rendered) => {
            checks.push(Kind::Implicit, node, source);
        }
        _ if last.starts_with("waitFor") && last != "waitForTimeout" => {
            checks.push(Kind::Implicit, node, source);
        }
        // supertest: `request(app).get('/').expect(200)`.
        _ if last == "expect" => checks.push(Kind::Real, node, source),
        [_] | ["this", _] => checks.call(last, node.start_byte(), looks_asserting(last)),
        _ => checks.member(last, node.start_byte(), looks_asserting(last)),
    }
}

fn is_query(name: &str) -> bool {
    ["getBy", "getAllBy", "findBy", "findAllBy"]
        .iter()
        .any(|query| name.starts_with(query))
}

/// `expect(value)` with the modifiers and matcher that follow it.
struct Expectation<'t, 'a> {
    /// The whole chain, up to the last matcher call.
    top: Node<'t>,
    modifiers: Vec<&'a str>,
    matcher: &'a str,
    /// The matcher's arguments; `None` for a chai property such as `.to.be.true`.
    expected: Option<Vec<Node<'t>>>,
}

fn expectation<'t, 'a>(call: Node<'t>, source: &'a str) -> Option<Expectation<'t, 'a>> {
    let mut top = call;
    let mut names = Vec::new();
    let mut matched: Option<(usize, Vec<Node<'t>>)> = None;
    while let Some(parent) = top.parent() {
        match parent.kind() {
            "member_expression" if parent.child_by_field_name("object") == Some(top) => {
                names.push(field_text(parent, source, "property"));
            }
            "call_expression" if parent.child_by_field_name("function") == Some(top) => {
                if matched.is_none() && !names.is_empty() {
                    matched = Some((names.len() - 1, arguments(parent)));
                }
            }
            "non_null_expression" => {}
            _ => break,
        }
        top = parent;
    }
    let (index, expected) = match matched {
        Some((index, expected)) => (index, Some(expected)),
        None => (names.len().checked_sub(1)?, None),
    };
    if expected.is_none()
        && (CHAIN_WORDS.contains(&names[index])
            || !names[..index].iter().any(|name| CHAIN_WORDS.contains(name)))
    {
        return None;
    }
    Some(Expectation {
        top,
        matcher: names[index],
        modifiers: names[..index].to_vec(),
        expected,
    })
}

fn expect(
    node: Node<'_>,
    parts: &[&str],
    context: &Context<'_>,
    names: &OwnNames,
    checks: &mut Checks,
) {
    let source = context.source;
    // Without a matcher nothing is checked.
    let Some(expectation) = expectation(node, source) else {
        return;
    };
    let is_promise = matches!(parts, [_, "poll" | "element"])
        || expectation
            .modifiers
            .iter()
            .any(|name| matches!(*name, "resolves" | "rejects"));
    let kind = if is_promise && is_dropped(expectation.top) {
        Kind::Unawaited
    } else if let Some(value) = arguments(node).first()
        && !expectation.modifiers.contains(&"not")
        && !is_promise
        && !too_deep(*value)
    {
        matcher_kind(strip(*value), &expectation, context, names)
    } else {
        Kind::Real
    };
    checks.push(kind, expectation.top, source);
}

/// Whether nothing uses an expression's value, so nothing waits for its promise.
fn is_dropped(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "expression_statement"
            || parent.kind() == "unary_expression"
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "void")
    })
}

fn matcher_kind(
    value: Node<'_>,
    expectation: &Expectation<'_, '_>,
    context: &Context<'_>,
    names: &OwnNames,
) -> Kind {
    let source = context.source;
    let matcher = expectation.matcher;
    let expected = expectation
        .expected
        .as_ref()
        .and_then(|arguments| arguments.first())
        .map(|argument| strip(*argument));
    let expects_true = matches!(matcher, "toBeTruthy" | "ok" | "true")
        || expected.is_some_and(|expected| expected.kind() == "true");
    let always = match matcher {
        _ if EQUALITY_MATCHERS.contains(&matcher) => expected.is_some_and(|expected| {
            let new_object = matches!(
                value.kind(),
                "object" | "array" | "regex" | "arrow_function"
            );
            same(value, expected, source) && !(new_object && IDENTITY_MATCHERS.contains(&matcher))
                || expected.kind() == "true" && is_true(value, source)
        }),
        "true" => is_true(value, source),
        "toBeTruthy" | "ok" | "toBeDefined" | "exist" => is_truthy(value, source),
        "toBeFalsy" => matches!(value.kind(), "false" | "null" | "undefined"),
        "toBeNull" | "null" => value.kind() == "null",
        "toBeUndefined" | "undefined" => value.kind() == "undefined",
        "false" => value.kind() == "false",
        _ => false,
    };
    if always {
        return Kind::AlwaysTrue;
    }
    let searches = match matcher {
        "toContain" | "toMatch" | "include" | "contain" | "match" => {
            expected.is_some_and(is_literal) && own(value, context, names) == Some(Own::Source)
        }
        _ => expects_true && searches_own_source(value, context, names),
    };
    if searches {
        Kind::OwnSource
    } else {
        Kind::Real
    }
}

fn node_assert(
    node: Node<'_>,
    name: &str,
    args: &[Node<'_>],
    context: &Context<'_>,
    names: &OwnNames,
    checks: &mut Checks,
) {
    let source = context.source;
    let first = args.first().map(|argument| strip(*argument));
    let second = args.get(1).map(|argument| strip(*argument));
    let kind = match name {
        "rejects" | "doesNotReject" if is_dropped(node) => Kind::Unawaited,
        _ if first.is_some_and(too_deep) => Kind::Real,
        "assert" | "ok" | "isTrue" | "isOk" => match first {
            Some(value) if is_truthy(value, source) => Kind::AlwaysTrue,
            Some(value) if searches_own_source(value, context, names) => Kind::OwnSource,
            _ => Kind::Real,
        },
        _ if EQUALITY_MATCHERS.contains(&name) => match (first, second) {
            (Some(left), Some(right))
                if same(left, right, source) && !matches!(left.kind(), "object" | "array") =>
            {
                Kind::AlwaysTrue
            }
            _ => Kind::Real,
        },
        _ => Kind::Real,
    };
    checks.push(kind, node, source);
}

fn same(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    same_operand(
        node_text(strip(left), source),
        node_text(strip(right), source),
    )
}

/// Exactly `true`, whatever the program state.
fn is_true(node: Node<'_>, source: &str) -> bool {
    let node = strip(node);
    match node.kind() {
        "true" => true,
        "binary_expression" => {
            let side = |field| node.child_by_field_name(field);
            let (Some(left), Some(right)) = (side("left"), side("right")) else {
                return false;
            };
            match field_text(node, source, "operator") {
                "===" | "==" | ">=" | "<=" => same(left, right, source),
                "&&" => is_true(left, source) && is_true(right, source),
                "||" => is_true(left, source) || is_true(right, source),
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_truthy(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "object" | "array" | "regex" | "arrow_function" => true,
        "string" => children(node)
            .iter()
            .any(|part| part.kind() == "string_fragment"),
        "number" => node_text(node, source)
            .chars()
            .any(|ch| matches!(ch, '1'..='9')),
        _ => is_true(node, source),
    }
}

// ── The test's own source ───────────────────────────────────────────────────────────────────

fn is_literal(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "regex")
        || node.kind() == "template_string"
            && children(node)
                .iter()
                .all(|part| part.kind() != "template_substitution")
}

/// Whether an expression is `<own text>.includes('literal')`.
fn searches_own_source(node: Node<'_>, context: &Context<'_>, names: &OwnNames) -> bool {
    let source = context.source;
    node.kind() == "call_expression"
        && node
            .child_by_field_name("function")
            .is_some_and(|function| {
                matches!(
                    field_text(function, source, "property"),
                    "includes" | "match"
                ) && function
                    .child_by_field_name("object")
                    .is_some_and(|text| own(text, context, names) == Some(Own::Source))
            })
        && arguments(node)
            .first()
            .is_some_and(|text| is_literal(*text))
}

fn track_name(node: Node<'_>, context: &Context<'_>, names: &mut OwnNames) {
    let source = context.source;
    match node.kind() {
        "variable_declarator" => {
            if let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) && name.kind() == "identifier"
                && !too_deep(value)
            {
                let value = own(value, context, names);
                names.assign(node_text(name, source), value);
            }
        }
        "import_statement" => {
            let imported = field_text(node, source, "source").trim_matches(['\'', '"']);
            if let Some(file) = imported.strip_suffix("?raw")
                && resolve_beside(context.path, file).as_deref() == Some(context.path)
                && let Some(clause) = children(node)
                    .iter()
                    .find(|child| child.kind() == "import_clause")
                && let Some(name) = children(*clause).first()
            {
                names.assign(node_text(*name, source), Some(Own::Source));
            }
        }
        _ => {}
    }
}

/// Whether an expression is this file's own path, a handle on it or its text.
fn own(node: Node<'_>, context: &Context<'_>, names: &OwnNames) -> Option<Own> {
    let node = strip(node);
    let source = context.source;
    match node.kind() {
        "identifier" => match node_text(node, source) {
            "__filename" => Some(Own::Path),
            name => names.get(name),
        },
        "await_expression" => own(*children(node).first()?, context, names),
        "member_expression" => matches!(
            compact(node_text(node, source)).as_str(),
            "import.meta.url" | "import.meta.filename" | "import.meta.path"
        )
        .then_some(Own::Path),
        "call_expression" | "new_expression" => {
            let function = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("constructor"))?;
            let name = if function.kind() == "member_expression" {
                field_text(function, source, "property")
            } else {
                node_text(function, source)
            };
            let args = arguments(node);
            let first = args
                .first()
                .and_then(|argument| own(*argument, context, names));
            let receiver = function
                .child_by_field_name("object")
                .and_then(|object| own(object, context, names));
            match (name, first, receiver) {
                ("fileURLToPath" | "URL", Some(Own::Path), _) => Some(Own::Path),
                ("URL" | "join" | "resolve", _, _) if joins_own_path(&args, context) => {
                    Some(Own::Path)
                }
                ("readFileSync" | "readFile", Some(Own::Path), _)
                | ("text", _, Some(Own::Handle))
                | ("toString", _, Some(Own::Source)) => Some(Own::Source),
                ("file", Some(Own::Path), _) => Some(Own::Handle),
                ("render", _, None) => Some(Own::Rendered),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `new URL('./own.test.ts', import.meta.url)` or `join(__dirname, 'own.test.ts')`.
fn joins_own_path(args: &[Node<'_>], context: &Context<'_>) -> bool {
    let mut literals = Vec::new();
    let mut anchored = false;
    for argument in args {
        let text = node_text(*argument, context.source);
        match argument.kind() {
            "string" => literals.push(text.trim_matches(['\'', '"'])),
            _ if matches!(
                compact(text).as_str(),
                "__dirname" | "import.meta.dirname" | "import.meta.dir" | "import.meta.url"
            ) =>
            {
                anchored = true;
            }
            _ => return false,
        }
    }
    anchored
        && !literals.is_empty()
        && resolve_beside(context.path, &literals.join("/")).as_deref() == Some(context.path)
}
