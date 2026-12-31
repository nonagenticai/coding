//! Step definitions in Python: `pytest-bdd` and `behave`.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::super::{children, field_text, node_start_line, node_text, python, visit};
use super::absence::{
    about_address, called_name, equality_says_absent, guard_says_absent, says_absent,
};
use super::pattern::{Bounds, Written};
use super::{Body, FileSteps, Found, Keyword, MAX_LITERAL_PARTS, unescape};
use crate::intelligence::gherkin::StepRole;

static DEFAULT_MATCHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\buse_(?:default_)?step_matcher\(\s*['"](\w+)['"]"#).expect("behave matcher")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framework {
    PytestBdd,
    Behave,
    /// Imported through another module of the project.
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct Binding {
    keyword: Keyword,
    framework: Framework,
}

struct Context<'t> {
    source: &'t str,
    functions: HashMap<&'t str, Binding>,
    /// Module-level names that hold a string.
    constants: HashMap<&'t str, Node<'t>>,
    /// Where the file selects another behave matcher, in order.
    matchers: Vec<(usize, &'t str)>,
    default_matcher: &'t str,
}

/// The behave matcher an `environment.py` selects for every step file.
pub(super) fn default_matcher(environment: &str) -> Option<&str> {
    DEFAULT_MATCHER
        .captures(environment)
        .and_then(|found| found.get(1))
        .map(|name| name.as_str())
}

/// The keyword a decorator stands for; `None` for any other name.
fn keyword(name: &str) -> Option<Keyword> {
    match name {
        "given" | "Given" => Some(Keyword::Role(StepRole::Given)),
        "when" | "When" => Some(Keyword::Role(StepRole::When)),
        "then" | "Then" => Some(Keyword::Role(StepRole::Then)),
        "step" | "Step" => Some(Keyword::Any),
        _ => None,
    }
}

/// The framework a module belongs to; `None` when its `given` is something else.
fn framework(module: &str) -> Option<Framework> {
    if module.starts_with("pytest_bdd") {
        Some(Framework::PytestBdd)
    } else if module.starts_with("behave") {
        Some(Framework::Behave)
    } else if module.starts_with("hypothesis") {
        None
    } else {
        Some(Framework::Unknown)
    }
}

pub(super) fn read(source: &str, root: Node<'_>, default_matcher: &str) -> FileSteps {
    let context = context(source, root, default_matcher);
    let mut file = FileSteps::default();
    visit(root, &mut |node| {
        if node.kind() == "decorated_definition"
            && let Some(function) = node.child_by_field_name("definition")
            && function.kind() == "function_definition"
        {
            for decorator in children(node) {
                if decorator.kind() == "decorator"
                    && let Some(call) = children(decorator).first()
                    && call.kind() == "call"
                    && let Some(found) = definition(*call, function, root, &context)
                {
                    file.found.push(found);
                }
            }
        }
        true
    });
    file
}

fn context<'t>(source: &'t str, root: Node<'t>, default_matcher: &'t str) -> Context<'t> {
    let mut context = Context {
        source,
        functions: HashMap::new(),
        constants: HashMap::new(),
        matchers: Vec::new(),
        default_matcher,
    };
    visit(root, &mut |node| {
        match node.kind() {
            "import_from_statement" => import(node, &mut context),
            "assignment" => {
                if let Some(value) = node.child_by_field_name("right") {
                    let name = field_text(node, source, "left");
                    context.constants.insert(name, value);
                }
            }
            "call"
                if matches!(
                    called_name(node, source),
                    "use_step_matcher" | "step_matcher"
                ) =>
            {
                if let Some(name) = arguments(node).first() {
                    let name = node_text(*name, source).trim_matches(['\'', '"']);
                    context.matchers.push((node.start_byte(), name));
                }
            }
            _ => {}
        }
        node.kind() != "function_definition"
    });
    context
}

fn import<'t>(node: Node<'t>, context: &mut Context<'t>) {
    let source = context.source;
    let Some(framework) = framework(field_text(node, source, "module_name")) else {
        // Whatever the names mean, they are not steps.
        for (name, local) in imported(node, source) {
            if keyword(name).is_some() {
                context.functions.remove(local);
                context.constants.insert(local, node);
            }
        }
        return;
    };
    for (name, local) in imported(node, source) {
        if let Some(keyword) = keyword(name) {
            context
                .functions
                .insert(local, Binding { keyword, framework });
        }
    }
    if children(node)
        .iter()
        .any(|child| child.kind() == "wildcard_import")
        && framework != Framework::Unknown
    {
        for name in [
            "given", "when", "then", "step", "Given", "When", "Then", "Step",
        ] {
            if let Some(keyword) = keyword(name) {
                context
                    .functions
                    .insert(name, Binding { keyword, framework });
            }
        }
    }
}

/// Imported names with the name each has in this file.
fn imported<'t>(node: Node<'t>, source: &'t str) -> Vec<(&'t str, &'t str)> {
    let mut cursor = node.walk();
    node.children_by_field_name("name", &mut cursor)
        .map(|name| {
            if name.kind() == "aliased_import" {
                (
                    field_text(name, source, "name"),
                    field_text(name, source, "alias"),
                )
            } else {
                (node_text(name, source), node_text(name, source))
            }
        })
        .collect()
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .filter(|arguments| arguments.kind() == "argument_list")
        .map_or_default(children)
}

/// The value of a positional argument, or of the keyword argument with this name.
fn argument<'t>(call: Node<'t>, source: &str, position: usize, name: &str) -> Option<Node<'t>> {
    let arguments = arguments(call);
    let (named, positional): (Vec<Node<'t>>, Vec<Node<'t>>) = arguments
        .into_iter()
        .partition(|argument| argument.kind() == "keyword_argument");
    positional.get(position).copied().or_else(|| {
        named
            .into_iter()
            .find(|argument| field_text(*argument, source, "name") == name)?
            .child_by_field_name("value")
    })
}

fn definition(
    call: Node<'_>,
    function: Node<'_>,
    root: Node<'_>,
    context: &Context<'_>,
) -> Option<Found> {
    let source = context.source;
    let called = call.child_by_field_name("function")?;
    let binding = if called.kind() == "attribute" {
        let framework = framework(field_text(called, source, "object"))
            .filter(|framework| *framework != Framework::Unknown)?;
        Binding {
            keyword: keyword(field_text(called, source, "attribute"))?,
            framework,
        }
    } else {
        let name = node_text(called, source);
        match context.functions.get(name) {
            Some(binding) => *binding,
            None if context.constants.contains_key(name) => return None,
            None => Binding {
                keyword: keyword(name)?,
                framework: Framework::Unknown,
            },
        }
    };
    let pattern = argument(call, source, 0, "name")?;
    let written = written(pattern, binding.framework, call.start_byte(), context);
    if written == Written::Unread && binding.framework == Framework::Unknown {
        return None;
    }
    let body = python::step_checks(source, function).map_or_else(Body::unknown, |checks| {
        Body::read(checks, function, root, source, is_absence)
    });
    Some(Found {
        line: node_start_line(call),
        role: binding.keyword.role(),
        by_keyword: true,
        text: written
            .text()
            .unwrap_or_else(|| node_text(pattern, source))
            .to_owned(),
        written,
        body,
    })
}

// ── Patterns ────────────────────────────────────────────────────────────────────────────────

fn written(node: Node<'_>, framework: Framework, at: usize, context: &Context<'_>) -> Written {
    let source = context.source;
    if node.kind() == "call" {
        return parser(node, context);
    }
    if node.kind() == "identifier"
        && let Some(value) = context.constants.get(node_text(node, source))
        && value.kind() == "call"
    {
        return parser(*value, context);
    }
    let Some(text) = literal(node, context, MAX_LITERAL_PARTS) else {
        return Written::Unread;
    };
    match framework {
        Framework::PytestBdd => Written::Exact(text),
        Framework::Unknown => Written::Parse(text),
        Framework::Behave => {
            let matcher = context
                .matchers
                .iter()
                .rev()
                .find(|(position, _)| *position < at)
                .map_or(context.default_matcher, |(_, name)| *name);
            match matcher {
                "parse" | "cfparse" => Written::Parse(text),
                "re" | "re0" => Written::Regex {
                    text,
                    flags: String::new(),
                    bounds: Bounds::Start,
                },
                name if name.contains("cucumber") => Written::Cucumber(text),
                _ => Written::Unread,
            }
        }
    }
}

/// `parsers.parse(...)`, `parsers.cfparse(...)`, `parsers.re(...)` or `parsers.string(...)`.
fn parser(call: Node<'_>, context: &Context<'_>) -> Written {
    let source = context.source;
    let Some(mut pattern) = argument(call, source, 0, "name") else {
        return Written::Unread;
    };
    let mut flags = argument(call, source, 1, "flags");
    if pattern.kind() == "call" && called_name(pattern, source) == "compile" {
        flags = argument(pattern, source, 1, "flags");
        let Some(inner) = argument(pattern, source, 0, "pattern") else {
            return Written::Unread;
        };
        pattern = inner;
    }
    let Some(text) = literal(pattern, context, MAX_LITERAL_PARTS) else {
        return Written::Unread;
    };
    match called_name(call, source) {
        "string" => Written::Exact(text),
        "parse" | "cfparse" => Written::Parse(text),
        "re" => {
            let flags = flags.map_or("", |flags| node_text(flags, source));
            let has = |short: &str, long: &str| {
                flags
                    .split(|ch: char| !ch.is_alphanumeric())
                    .any(|name| name == short || name == long)
            };
            let flags = [
                ("I", "IGNORECASE", 'i'),
                ("M", "MULTILINE", 'm'),
                ("S", "DOTALL", 's'),
                ("X", "VERBOSE", 'x'),
            ]
            .into_iter()
            .filter(|(short, long, _)| has(short, long))
            .map(|(_, _, flag)| flag)
            .collect();
            Written::Regex {
                text,
                flags,
                bounds: Bounds::Whole,
            }
        }
        _ => Written::Unread,
    }
}

/// The value of a string without interpolation, also when it is joined from several.
fn literal(node: Node<'_>, context: &Context<'_>, parts: usize) -> Option<String> {
    let parts = parts.checked_sub(1)?;
    let source = context.source;
    match node.kind() {
        "string" => string(node_text(node, source)),
        "concatenated_string" => {
            let mut text = String::new();
            for part in children(node) {
                text.push_str(&string(node_text(part, source))?);
            }
            Some(text)
        }
        "parenthesized_expression" => literal(*children(node).first()?, context, parts),
        "identifier" => literal(
            *context.constants.get(node_text(node, source))?,
            context,
            parts,
        ),
        "binary_operator" if field_text(node, source, "operator") == "+" => {
            let side = |field| literal(node.child_by_field_name(field)?, context, parts);
            Some(side("left")? + &side("right")?)
        }
        _ => None,
    }
}

/// The value of one string literal; `None` for bytes and f-strings.
fn string(text: &str) -> Option<String> {
    let quote = text.find(['\'', '"'])?;
    let prefix = text[..quote].to_ascii_lowercase();
    if prefix.contains(['f', 'b', 't']) {
        return None;
    }
    let quoted = &text[quote..];
    let width = if quoted.len() >= 6 && (quoted.starts_with("'''") || quoted.starts_with("\"\"\""))
    {
        3
    } else {
        1
    };
    let inner = quoted.get(width..quoted.len().checked_sub(width)?)?;
    Some(if prefix.contains('r') {
        inner.to_owned()
    } else {
        unescape(inner, true)
    })
}

// ── What a step checks ──────────────────────────────────────────────────────────────────────

/// Whether a check only says that something is not there.
fn is_absence(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "assert_statement" => children(node)
            .first()
            .is_some_and(|condition| says_absent(*condition, source, false)),
        "raise_statement" => guard_says_absent(node, source),
        "call" => {
            let name = called_name(node, source);
            let args = arguments(node);
            if name == "expect" {
                return args
                    .first()
                    .is_some_and(|subject| !about_address(*subject, source))
                    && expectation_says_absent(node, source);
            }
            match (name, &args[..]) {
                ("assertNotIn" | "assertIsNone" | "assertNotRegex" | "assertNotContains", args) => {
                    !args.iter().any(|value| about_address(*value, source))
                }
                ("assertTrue", [value, ..]) => says_absent(*value, source, false),
                ("assertFalse", [value, ..]) => says_absent(*value, source, true),
                ("assertEqual" | "assertEquals" | "assertIs", [left, right, ..]) => {
                    equality_says_absent(*left, *right, source, false)
                }
                ("until_not", _) => true,
                _ => name.starts_with("wait_for") && super::waits_for_absence(node, source),
            }
        }
        _ => false,
    }
}

/// Playwright's `expect(locator).not_to_be_visible()` and similar, from the `expect(...)` call.
fn expectation_says_absent(expect: Node<'_>, source: &str) -> bool {
    let Some(matcher) = expect
        .parent()
        .filter(|parent| parent.kind() == "attribute")
    else {
        return false;
    };
    match field_text(matcher, source, "attribute") {
        "to_be_hidden"
        | "not_to_be_visible"
        | "not_to_be_attached"
        | "not_to_be_in_viewport"
        | "not_to_contain_text" => true,
        "to_have_count" => matcher
            .parent()
            .and_then(|call| arguments(call).first().copied())
            .is_some_and(|count| node_text(count, source) == "0"),
        _ => false,
    }
}
