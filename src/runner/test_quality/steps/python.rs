//! Step definitions in Python: `pytest-bdd` and `behave`.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::super::{
    TestLang, children, common_segments, directory, field_text, node_start_line, node_text, parse,
    path_stem, python, source_lang, visit,
};
use super::absence::{
    about_address, called_name, equality_says_absent, guard_says_absent, says_absent,
};
use super::pattern::{Bounds, Written};
use super::{Body, FileSteps, Found, Keyword, MAX_LITERAL_PARTS, unescape};
use crate::intelligence::gherkin::StepRole;

static DEFAULT_MATCHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\buse_(?:default_)?step_matcher\(\s*['"](\w+)['"]"#).expect("behave matcher")
});

/// `from <module> import <names>`.
static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfrom[ \t]+([\w.]+)[ \t]+import[ \t]*(\([^)]*\)|[^\n]*)").expect("python import")
});
/// How many modules in a row may hand the step decorators on.
const MAX_HANDED_ON: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framework {
    PytestBdd,
    Behave,
}

#[derive(Debug, Clone, Copy)]
struct Binding {
    keyword: Keyword,
    framework: Framework,
}

/// The step decorators each module of the tree has, so that another can import them from it.
#[derive(Debug, Default)]
pub(super) struct Shared {
    /// By path without extension.
    modules: BTreeMap<String, HashMap<String, Binding>>,
    /// The keys of `modules` by their last part.
    by_name: HashMap<String, Vec<String>>,
    /// Every module by its path without extension, and whether it may wrap a framework: it uses
    /// one or was not read.
    wrappers: BTreeMap<String, bool>,
}

impl Shared {
    /// Read the modules that import the decorators from a framework, then those that import them
    /// from such a module. `unread` lists files that were not read.
    pub(super) fn read<'a>(
        files: impl Iterator<Item = (&'a str, TestLang, &'a str)>,
        unread: &[&str],
    ) -> Self {
        let files: Vec<_> = files.collect();
        let read = files
            .iter()
            .map(|(path, _, text)| (*path, uses_framework(text)));
        let unread = unread
            .iter()
            .filter(|path| source_lang(path) == Some(TestLang::Python))
            .map(|path| (*path, true));
        let mut shared = Self {
            wrappers: read
                .chain(unread)
                .map(|(path, wraps)| (path_stem(path).to_owned(), wraps))
                .collect(),
            ..Self::default()
        };
        for round in 0..MAX_HANDED_ON {
            let mut found = Vec::new();
            for (path, lang, text) in &files {
                let imports = if round == 0 {
                    uses_framework(text)
                } else {
                    !shared.modules.contains_key(path_stem(path)) && shared.is_used(path, text)
                };
                if imports && let Some(tree) = parse(*lang, text) {
                    let context = context(path, text, tree.root_node(), "", &shared);
                    let names: HashMap<String, Binding> = context
                        .functions
                        .iter()
                        .map(|(name, binding)| ((*name).to_owned(), *binding))
                        .collect();
                    if !names.is_empty() {
                        found.push((path_stem(path).to_owned(), names));
                    }
                }
            }
            if found.is_empty() {
                break;
            }
            for (stem, names) in found {
                let name = stem.rsplit('/').next().unwrap_or(&stem).to_owned();
                shared.by_name.entry(name).or_default().push(stem.clone());
                shared.modules.insert(stem, names);
            }
        }
        shared
    }

    /// The step decorators of `module` as the file at `path` names it.
    fn module(&self, path: &str, module: &str) -> Option<&HashMap<String, Binding>> {
        let name = module.trim_start_matches('.');
        let file = name.replace('.', "/");
        if name.len() < module.len() {
            return self.modules.get(&relative(path, module));
        }
        let stem = self
            .by_name
            .get(file.rsplit('/').next()?)?
            .iter()
            .filter(|stem| {
                stem.strip_suffix(file.as_str())
                    .is_some_and(|before| before.is_empty() || before.ends_with('/'))
            })
            .max_by_key(|stem| common_segments(stem, path))?;
        self.modules.get(stem)
    }

    /// Whether `step` of `module`, which the file at `path` imports, may be a step decorator. That
    /// of another package is not, unless the package is named after BDD.
    fn may_wrap(&self, path: &str, module: &str) -> bool {
        let name = module.trim_start_matches('.');
        if name.len() < module.len() {
            let file = relative(path, module);
            return self.wrappers.get(&file).copied().unwrap_or(true);
        }
        let file = name.replace('.', "/");
        let suffix = format!("/{file}");
        ["bdd", "behave", "cucumber", "gherkin"]
            .iter()
            .any(|word| name.contains(word))
            || self
                .wrappers
                .iter()
                .any(|(stem, wraps)| *wraps && (*stem == file || stem.ends_with(&suffix)))
    }

    /// Whether a module gives a step decorator a name of its own.
    pub(super) fn renames(&self) -> bool {
        self.modules
            .values()
            .flat_map(HashMap::keys)
            .any(|name| keyword(name).is_none())
    }

    /// Whether a file imports a step decorator from another module of the tree.
    pub(super) fn is_used(&self, path: &str, text: &str) -> bool {
        !self.modules.is_empty()
            && IMPORT.captures_iter(text).any(|import| {
                let part = |index| import.get(index).map_or("", |part| part.as_str());
                self.module(path, part(1)).is_some_and(|names| {
                    part(2)
                        .split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '*')
                        .any(|word| word == "*" || names.contains_key(word))
                })
            })
    }
}

fn uses_framework(text: &str) -> bool {
    text.contains("pytest_bdd") || text.contains("behave")
}

/// The path without extension of a module such as `..common.steps`, imported by `path`.
fn relative(path: &str, module: &str) -> String {
    let name = module.trim_start_matches('.');
    let mut base = directory(path);
    for _ in 1..module.len() - name.len() {
        base = directory(base);
    }
    let file = name.replace('.', "/");
    [base, &file]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

struct Context<'t> {
    path: &'t str,
    source: &'t str,
    functions: HashMap<&'t str, Binding>,
    shared: &'t Shared,
    /// Module-level names that hold a string, and other names that are no step decorators.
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

/// The framework a module belongs to. Other packages have a `given` or `step` as well.
fn framework(module: &str) -> Option<Framework> {
    match module.split('.').next() {
        Some("pytest_bdd") => Some(Framework::PytestBdd),
        Some("behave") => Some(Framework::Behave),
        _ => None,
    }
}

pub(super) fn read(
    path: &str,
    source: &str,
    root: Node<'_>,
    default_matcher: &str,
    shared: &Shared,
) -> FileSteps {
    let context = context(path, source, root, default_matcher, shared);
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

fn context<'t>(
    path: &'t str,
    source: &'t str,
    root: Node<'t>,
    default_matcher: &'t str,
    shared: &'t Shared,
) -> Context<'t> {
    let mut context = Context {
        path,
        source,
        functions: HashMap::new(),
        shared,
        constants: HashMap::new(),
        matchers: Vec::new(),
        default_matcher,
    };
    visit(root, &mut |node| {
        match node.kind() {
            "import_from_statement" => import(node, &mut context),
            "function_definition" => {
                let name = field_text(node, source, "name");
                if keyword(name).is_some()
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "module")
                {
                    context.functions.remove(name);
                    context.constants.insert(name, node);
                }
            }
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
    let shared = context.shared;
    let module = field_text(node, source, "module_name");
    let wildcard = children(node)
        .iter()
        .any(|child| child.kind() == "wildcard_import");
    let Some(framework) = framework(module) else {
        let names = shared.module(context.path, module);
        if wildcard && let Some(names) = names {
            let names = names
                .iter()
                .map(|(name, binding)| (name.as_str(), *binding));
            context.functions.extend(names);
        }
        for (name, local) in imported(node, source) {
            if let Some(binding) = names.and_then(|names| names.get(name)) {
                context.functions.insert(local, *binding);
            } else if keyword(local).is_some() {
                // Whatever the name means, it is not a step.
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
    if wildcard {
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

/// The keyword and framework of a decorator; `None` when it does not define a step. There is no
/// framework when it may define one in a way that cannot be read.
fn decorator(called: Node<'_>, context: &Context<'_>) -> Option<(Keyword, Option<Framework>)> {
    let source = context.source;
    if called.kind() == "attribute" {
        let keyword = keyword(field_text(called, source, "attribute"))?;
        let object = field_text(called, source, "object");
        let framework = framework(object);
        // Of an object, `step` is a common name: `allure.step`, `trace.step`.
        let known = framework.is_some()
            || !is_unrelated(object) && (keyword != Keyword::Any || object.contains("bdd"));
        return known.then_some((keyword, framework));
    }
    let name = node_text(called, source);
    if let Some(binding) = context.functions.get(name) {
        return Some((binding.keyword, Some(binding.framework)));
    }
    let keyword = keyword(name)?;
    let origin = context.constants.get(name);
    let steps = directory(context.path)
        .split('/')
        .any(|part| part == "steps");
    if origin.is_none() && steps {
        // behave gives the files in `steps` its decorators without an import.
        return Some((keyword, Some(Framework::Behave)));
    }
    let module = origin
        .filter(|origin| origin.kind() == "import_from_statement")
        .map(|origin| field_text(*origin, source, "module_name"));
    let may_define = match module {
        Some(module) if is_unrelated(module) => false,
        _ if keyword != Keyword::Any => true,
        Some(module) => context.shared.may_wrap(context.path, module),
        None => uses_framework(source),
    };
    may_define.then_some((keyword, None))
}

/// Whether a module has a `given` that is known to be something else.
fn is_unrelated(module: &str) -> bool {
    module.split('.').next() == Some("hypothesis")
}

fn definition(
    call: Node<'_>,
    function: Node<'_>,
    root: Node<'_>,
    context: &Context<'_>,
) -> Option<Found> {
    let source = context.source;
    let called = call.child_by_field_name("function")?;
    let (keyword, framework) = decorator(called, context)?;
    let pattern = argument(call, source, 0, "name")?;
    let written = match framework {
        Some(framework) => written(pattern, framework, call.start_byte(), context),
        None => Written::Unread,
    };
    let body = python::step_checks(source, function).map_or_else(Body::unknown, |checks| {
        Body::read(checks, function, root, source, is_absence)
    });
    Some(Found {
        line: node_start_line(call),
        role: keyword.role(),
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
