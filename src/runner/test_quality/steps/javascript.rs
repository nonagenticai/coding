//! Step definitions in JavaScript and TypeScript: `playwright-bdd` and `cucumber-js`.

use std::collections::{BTreeSet, HashMap, HashSet};

use tree_sitter::Node;

use super::super::{
    children, field_text, javascript, node_start_line, node_text, starts_with_word, visit,
};
use super::absence::{
    about_address, called_name, equality_says_absent, guard_says_absent, says_absent,
};
use super::pattern::{Bounds, Written};
use super::{Body, FileSteps, Found, Keyword, MAX_LITERAL_PARTS, unescape};
use crate::intelligence::gherkin::StepRole;

/// Matchers that, negated, only say that something is not there.
const PRESENCE_MATCHERS: &[&str] = &[
    "toContain",
    "toContainEqual",
    "toContainText",
    "toMatch",
    "toBeVisible",
    "toBeAttached",
    "toBeInViewport",
    "toBeInTheDocument",
    "contain",
    "contains",
    "include",
    "includes",
    "match",
    "exist",
    "visible",
];

/// Exported step functions by the name they were given: `const { Given: Gegeven } = createBdd()`.
pub(super) type Renamed = HashMap<String, Keyword>;

#[derive(Debug, Clone, Copy)]
struct Binding {
    keyword: Keyword,
    /// Imported or destructured in this file, so a step function whatever its arguments are.
    known: bool,
}

#[derive(Debug, Default)]
struct Names<'a> {
    functions: HashMap<&'a str, Binding>,
    /// Objects whose members are the step functions.
    objects: BTreeSet<&'a str>,
    /// Names the file declares itself, for example as functions of another test style.
    declared: BTreeSet<&'a str>,
}

/// The keyword a step function stands for; `None` for any other name.
fn keyword(name: &str) -> Option<Keyword> {
    match name {
        "Given" => Some(Keyword::Role(StepRole::Given)),
        "When" => Some(Keyword::Role(StepRole::When)),
        "Then" => Some(Keyword::Role(StepRole::Then)),
        "And" | "But" | "Step" | "defineStep" => Some(Keyword::Any),
        _ => None,
    }
}

/// The step functions `createBdd()` hands out in this file under another name.
pub(super) fn renamed(source: &str, root: Node<'_>, renamed: &mut Renamed) {
    let names = names(source, root, &Renamed::new());
    for (name, binding) in names.functions {
        if binding.known && keyword(name).is_none() {
            renamed.insert(name.to_owned(), binding.keyword);
        }
    }
}

pub(super) fn read(path: &str, source: &str, root: Node<'_>, renamed: &Renamed) -> FileSteps {
    let names = names(source, root, renamed);
    let constants = constants(source, root);
    let expects = javascript::expect_names(source, root);
    let mut file = FileSteps::default();
    let mut add = |call: Node<'_>, pattern: Node<'_>, handler: Node<'_>, binding: Binding| {
        let written = written(pattern, source, &constants, MAX_LITERAL_PARTS);
        if written == Written::Unread && !binding.known {
            return;
        }
        file.found.push(Found {
            line: node_start_line(call),
            role: binding.keyword.role(),
            by_keyword: false,
            text: written
                .text()
                .unwrap_or_else(|| node_text(pattern, source))
                .to_owned(),
            written,
            body: body(path, source, root, handler, &expects),
        });
    };
    visit(root, &mut |node| {
        match node.kind() {
            "call_expression" => {
                let args = arguments(node);
                if let [pattern, .., handler] = args[..]
                    && let Some(binding) = step_function(node, source, &names)
                {
                    add(node, pattern, handler, binding);
                }
            }
            "decorator" => {
                if let Some(call) = children(node).first()
                    && call.kind() == "call_expression"
                    && let Some(binding) = step_function(*call, source, &names)
                    && let Some(pattern) = arguments(*call).first()
                    && let Some(method) = decorated(node)
                {
                    add(*call, *pattern, method, binding);
                }
            }
            _ => {}
        }
        true
    });
    visit(root, &mut |node| {
        if node.kind() == "call_expression"
            && called_name(node, source) == "defineParameterType"
            && let Some(options) = arguments(node).first()
        {
            parameter_type(*options, source, &constants, &mut file);
        }
        true
    });
    file
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .filter(|arguments| arguments.kind() == "arguments")
        .map_or_default(children)
}

/// The method a decorator belongs to.
fn decorated(decorator: Node<'_>) -> Option<Node<'_>> {
    if let Some(parent) = decorator.parent()
        && parent.kind() == "method_definition"
    {
        return Some(parent);
    }
    let mut next = decorator.next_named_sibling();
    while let Some(sibling) = next {
        match sibling.kind() {
            "decorator" | "comment" => next = sibling.next_named_sibling(),
            "method_definition" => return Some(sibling),
            _ => return None,
        }
    }
    None
}

// ── Names ───────────────────────────────────────────────────────────────────────────────────

fn names<'a>(source: &'a str, root: Node<'_>, renamed: &Renamed) -> Names<'a> {
    let mut names = Names::default();
    visit(root, &mut |node| {
        match node.kind() {
            "import_statement" => import(node, source, renamed, &mut names),
            "variable_declarator" => declaration(node, source, &mut names),
            "function_declaration" => {
                names.declared.insert(field_text(node, source, "name"));
            }
            _ => {}
        }
        true
    });
    names
}

fn is_framework(module: &str) -> bool {
    module.contains("cucumber") || module.contains("playwright-bdd")
}

fn import<'a>(node: Node<'_>, source: &'a str, renamed: &Renamed, names: &mut Names<'a>) {
    let framework = is_framework(field_text(node, source, "source"));
    visit(node, &mut |part| {
        match part.kind() {
            "import_specifier" => {
                let name = field_text(part, source, "name");
                let alias = field_text(part, source, "alias");
                let local = if alias.is_empty() { name } else { alias };
                let found =
                    keyword(name).or_else(|| renamed.get(name).copied().filter(|_| !framework));
                if let Some(keyword) = found {
                    names.functions.insert(
                        local,
                        Binding {
                            keyword,
                            known: true,
                        },
                    );
                }
            }
            "namespace_import" if framework => {
                if let Some(name) = children(part).first() {
                    names.objects.insert(node_text(*name, source));
                }
            }
            _ => {}
        }
        true
    });
}

fn declaration<'a>(node: Node<'_>, source: &'a str, names: &mut Names<'a>) {
    let (Some(name), Some(value)) = (
        node.child_by_field_name("name"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    let creates = value.kind() == "call_expression"
        && (called_name(value, source) == "createBdd"
            || called_name(value, source) == "require" && is_framework(node_text(value, source)));
    if name.kind() == "identifier" {
        let local = node_text(name, source);
        if creates {
            names.objects.insert(local);
        } else if value.kind() == "member_expression"
            && let Some(keyword) = keyword(field_text(value, source, "property"))
        {
            names.functions.insert(
                local,
                Binding {
                    keyword,
                    known: true,
                },
            );
        } else {
            names.declared.insert(local);
        }
        return;
    }
    if name.kind() != "object_pattern" {
        return;
    }
    for part in children(name) {
        let (key, local) = match part.kind() {
            "shorthand_property_identifier_pattern" => {
                (node_text(part, source), node_text(part, source))
            }
            "pair_pattern" => (
                field_text(part, source, "key"),
                field_text(part, source, "value"),
            ),
            _ => continue,
        };
        if let Some(keyword) = keyword(key) {
            names.functions.insert(
                local,
                Binding {
                    keyword,
                    known: true,
                },
            );
        }
    }
}

/// The step function a call calls, if it calls one.
fn step_function(call: Node<'_>, source: &str, names: &Names<'_>) -> Option<Binding> {
    let function = call.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => {
            let name = node_text(function, source);
            if let Some(binding) = names.functions.get(name) {
                return Some(*binding);
            }
            // Some runners provide the three keywords as globals or as callback parameters.
            let keyword = keyword(name)
                .filter(|found| *found != Keyword::Any && !names.declared.contains(name))?;
            Some(Binding {
                keyword,
                known: false,
            })
        }
        "member_expression" => {
            let object = field_text(function, source, "object");
            let keyword = keyword(field_text(function, source, "property"))?;
            (names.objects.contains(object) || object == "this").then_some(Binding {
                keyword,
                known: object != "this",
            })
        }
        _ => None,
    }
}

// ── Patterns ────────────────────────────────────────────────────────────────────────────────

/// Constants of the file that hold a string or a regular expression.
type Constants<'t> = HashMap<&'t str, Node<'t>>;

fn constants<'t>(source: &'t str, root: Node<'t>) -> Constants<'t> {
    let mut constants = Constants::new();
    visit(root, &mut |node| {
        if node.kind() == "variable_declarator"
            && let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            && name.kind() == "identifier"
            && matches!(
                value.kind(),
                "string" | "template_string" | "regex" | "binary_expression" | "as_expression"
            )
        {
            constants.insert(node_text(name, source), value);
        }
        true
    });
    constants
}

fn written(node: Node<'_>, source: &str, constants: &Constants<'_>, parts: usize) -> Written {
    let Some(parts) = parts.checked_sub(1) else {
        return Written::Unread;
    };
    match node.kind() {
        "regex" => Written::Regex {
            text: field_text(node, source, "pattern").to_owned(),
            flags: field_text(node, source, "flags").to_owned(),
            bounds: Bounds::Anywhere,
        },
        "identifier" => constants
            .get(node_text(node, source))
            .map_or(Written::Unread, |value| {
                written(*value, source, constants, parts)
            }),
        "new_expression" if field_text(node, source, "constructor") == "RegExp" => {
            let args = arguments(node);
            let text = args
                .first()
                .and_then(|text| literal(*text, source, constants, parts));
            let flags = args.get(1).map_or(Some(String::new()), |flags| {
                literal(*flags, source, constants, parts)
            });
            match (text, flags) {
                (Some(text), Some(flags)) => Written::Regex {
                    text,
                    flags,
                    bounds: Bounds::Anywhere,
                },
                _ => Written::Unread,
            }
        }
        _ => literal(node, source, constants, parts).map_or(Written::Unread, Written::Cucumber),
    }
}

/// The value of a string without substitutions, also when it is joined from several.
fn literal(
    node: Node<'_>,
    source: &str,
    constants: &Constants<'_>,
    parts: usize,
) -> Option<String> {
    let parts = parts.checked_sub(1)?;
    match node.kind() {
        "string" | "template_string" => {
            if children(node)
                .iter()
                .any(|part| part.kind() == "template_substitution")
            {
                return None;
            }
            let text = node_text(node, source);
            Some(unescape(text.get(1..text.len().checked_sub(1)?)?, false))
        }
        "identifier" => literal(
            *constants.get(node_text(node, source))?,
            source,
            constants,
            parts,
        ),
        "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
            literal(*children(node).first()?, source, constants, parts)
        }
        "binary_expression" if field_text(node, source, "operator") == "+" => {
            let side = |field| literal(node.child_by_field_name(field)?, source, constants, parts);
            Some(side("left")? + &side("right")?)
        }
        _ => None,
    }
}

/// `defineParameterType({ name: 'color', regexp: /red|blue/ })`.
fn parameter_type(
    options: Node<'_>,
    source: &str,
    constants: &Constants<'_>,
    file: &mut FileSteps,
) {
    let mut name = None;
    let mut expressions = vec![None];
    for pair in children(options) {
        let Some(value) = pair.child_by_field_name("value") else {
            continue;
        };
        match field_text(pair, source, "key").trim_matches(['\'', '"']) {
            "name" => name = literal(value, source, constants, MAX_LITERAL_PARTS),
            "regexp" => {
                let values = if value.kind() == "array" {
                    children(value)
                } else {
                    vec![value]
                };
                expressions = values
                    .into_iter()
                    .map(
                        |value| match written(value, source, constants, MAX_LITERAL_PARTS) {
                            Written::Regex { text, .. } | Written::Cucumber(text) => Some(text),
                            _ => None,
                        },
                    )
                    .collect();
            }
            _ => {}
        }
    }
    if let Some(name) = name {
        file.parameters.push((name, expressions));
    }
}

// ── What a step checks ──────────────────────────────────────────────────────────────────────

fn body(
    path: &str,
    source: &str,
    root: Node<'_>,
    handler: Node<'_>,
    expects: &HashSet<&str>,
) -> Body {
    if let Some(checks) = javascript::step_checks(path, source, handler, expects) {
        return Body::read(checks, handler, root, source, is_absence);
    }
    let name = match handler.kind() {
        "identifier" => node_text(handler, source),
        "member_expression" => field_text(handler, source, "property"),
        _ => return Body::unknown(),
    };
    Body::named(name)
}

/// Whether a check only says that something is not there.
fn is_absence(node: Node<'_>, source: &str) -> bool {
    if node.kind() == "throw_statement" {
        return guard_says_absent(node, source);
    }
    let chain = Chain::read(node, source);
    if chain.root == "expect" || chain.has_matcher() {
        expectation_says_absent(&chain, source)
    } else if node_text(node, source).ends_with("should") {
        // Cypress: `cy.get(...).should('not.exist')`.
        node.parent()
            .and_then(|call| arguments(call).first().copied())
            .is_some_and(|matcher| {
                let text = node_text(matcher, source).trim_matches(['\'', '"', '`']);
                matches!(
                    text,
                    "not.exist"
                        | "not.be.visible"
                        | "not.contain"
                        | "not.contain.text"
                        | "not.include"
                        | "not.include.text"
                )
            })
    } else if chain.name().starts_with("waitFor") {
        super::waits_for_absence(node, source)
    } else {
        assert_says_absent(&chain, source)
    }
}

/// A chain of members and calls, last link first.
struct Chain<'t, 'a> {
    root: &'a str,
    root_arguments: Vec<Node<'t>>,
    links: Vec<(&'a str, Option<Vec<Node<'t>>>)>,
}

impl<'t, 'a> Chain<'t, 'a> {
    fn read(top: Node<'t>, source: &'a str) -> Self {
        let mut links = Vec::new();
        let mut called = None;
        let mut current = Some(top);
        let mut root = "";
        while let Some(node) = current {
            current = match node.kind() {
                "call_expression" => {
                    called = Some(arguments(node));
                    node.child_by_field_name("function")
                }
                "member_expression" => {
                    links.push((field_text(node, source, "property"), called.take()));
                    node.child_by_field_name("object")
                }
                "non_null_expression" | "parenthesized_expression" | "await_expression" => {
                    children(node).first().copied()
                }
                _ => {
                    root = node_text(node, source);
                    None
                }
            };
        }
        Self {
            root,
            root_arguments: called.unwrap_or_default(),
            links,
        }
    }

    /// The function the whole expression calls.
    fn name(&self) -> &'a str {
        self.links.first().map_or(self.root, |(name, _)| *name)
    }

    /// Whether it calls a matcher such as `toBe`, so that its root is an `expect` by some name.
    fn has_matcher(&self) -> bool {
        self.links
            .iter()
            .any(|(name, arguments)| arguments.is_some() && starts_with_word(name, &["to"]))
    }

    fn arguments(&self) -> &[Node<'t>] {
        match self.links.first() {
            Some((_, arguments)) => arguments.as_deref().unwrap_or_default(),
            None => &self.root_arguments,
        }
    }
}

fn expectation_says_absent(chain: &Chain<'_, '_>, source: &str) -> bool {
    let Some((matcher, expected)) = chain
        .links
        .iter()
        .find(|(_, arguments)| arguments.is_some())
        .filter(|(name, _)| !matches!(*name, "soft" | "poll" | "element"))
        .or_else(|| chain.links.first())
    else {
        return false;
    };
    let subject = chain
        .links
        .iter()
        .find(|(name, _)| matches!(*name, "soft" | "poll" | "element"))
        .and_then(|(_, arguments)| arguments.as_ref())
        .unwrap_or(&chain.root_arguments)
        .first();
    let Some(subject) = subject.copied() else {
        return false;
    };
    let negated = chain
        .links
        .iter()
        .filter(|(name, _)| *name == "not")
        .count()
        % 2
        == 1;
    let expected = expected.as_ref().and_then(|expected| expected.first());
    match *matcher {
        "toBeHidden" | "toBeNull" | "toBeUndefined" | "null" | "undefined" => {
            !negated && !about_address(subject, source)
        }
        "toHaveCount" | "toHaveLength" | "lengthOf" => {
            !negated && expected.is_some_and(|count| node_text(*count, source) == "0")
        }
        "toBe" | "toEqual" | "toStrictEqual" | "equal" | "equals" | "eq" | "eql" => expected
            .is_some_and(|expected| equality_says_absent(subject, *expected, source, negated)),
        "toBeTruthy" | "true" | "ok" => says_absent(subject, source, negated),
        "toBeFalsy" | "false" => says_absent(subject, source, !negated),
        matcher if PRESENCE_MATCHERS.contains(&matcher) => {
            negated && !about_address(subject, source)
        }
        _ => false,
    }
}

/// `assert(...)`, `assert.ok(...)` and the other functions of `node:assert` and chai.
fn assert_says_absent(chain: &Chain<'_, '_>, source: &str) -> bool {
    let arguments = chain.arguments();
    let Some(first) = arguments.first().copied() else {
        return false;
    };
    match chain.name() {
        "assert" | "ok" | "isTrue" | "isOk" => says_absent(first, source, false),
        "isFalse" | "isNotOk" | "notOk" => says_absent(first, source, true),
        "equal" | "strictEqual" | "deepEqual" | "deepStrictEqual" => arguments
            .get(1)
            .is_some_and(|second| equality_says_absent(first, *second, source, false)),
        "isNull" | "isUndefined" | "doesNotMatch" | "notMatch" | "notInclude" | "notExists" => {
            !about_address(first, source)
        }
        _ => false,
    }
}
