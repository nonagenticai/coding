//! Bounded in-process rules that a line-by-line regex table cannot express.
//!
//! Two analyses, ported from the Python `services/inline_rules.py`:
//!
//! * [`analyze_python_calls`] — a tree-sitter Python AST pass that resolves import aliases
//!   (`import os as o`, `from os import system as run`, `from subprocess import Popen as P`,
//!   `e = eval`) and flags dangerous qualified calls plus dangerous callables used as values,
//!   namespace escapes, SQL-build taint, deserialization, dynamic import/access, reverse-shell
//!   stdio redirection, native library loading and destructive OS calls.
//! * [`generic_secret_violations`] — a credential-named assignment of a long, high-entropy,
//!   mixed-class literal (`GITHUB_TOKEN = "..."`), bounded to 200 matches and 512-byte values.
//!
//! The AST walk is capped at [`MAX_AST_NODES`] non-anonymous nodes: past the cap the only
//! finding is [`AST_BUDGET_PATTERN`], which callers turn into a degraded (never safe) result.
//! Everything is linear in the input: no subprocess, no file I/O, no network, no LLM.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Parser};

use super::rules::{Category, Confidence, RuleGroup, Severity};

/// Engine label for findings produced by this module.
pub const INLINE_ENGINE: &str = "in-process-inline";
/// Hard node budget for one Python module's AST analysis.
pub const MAX_AST_NODES: usize = 100_000;
/// Pattern id of the degraded budget-exceeded finding.
pub const AST_BUDGET_PATTERN: &str = "ast_budget_exceeded";
/// A qualified name with more dot-separated parts than this is not resolved.
const MAX_QUALNAME_PARTS: usize = 24;
/// Minimum Shannon entropy (bits/char) for the generic secret rule.
pub const MIN_ENTROPY_BITS: f64 = 3.5;
/// Most generic-secret findings examined per buffer.
const MAX_SECRET_MATCHES: usize = 200;

const OS_MODULES: &[&str] = &["os", "posix", "nt"];
const DANGEROUS_ATTR_TARGETS: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "builtins",
    "__builtins__",
    "sys",
    "shutil",
    "importlib",
    "pty",
    "ctypes",
];
const NAMESPACE_DICT_TARGETS: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "builtins",
    "__builtins__",
    "pty",
    "ctypes",
];
const SUBPROCESS_FUNCS: &[&str] = &[
    "run",
    "call",
    "check_call",
    "check_output",
    "Popen",
    "getoutput",
    "getstatusoutput",
];
const DESERIALIZERS: &[&str] = &[
    "pickle.loads",
    "pickle.load",
    "pickle.Unpickler",
    "_pickle.loads",
    "_pickle.load",
    "cPickle.loads",
    "cPickle.load",
    "dill.loads",
    "dill.load",
    "marshal.loads",
    "marshal.load",
    "shelve.open",
    "jsonpickle.decode",
    "pandas.read_pickle",
    "yaml.unsafe_load",
    "yaml.unsafe_load_all",
    "yaml.full_load",
    "yaml.full_load_all",
];
const YAML_SAFE_LOADERS: &[&str] = &[
    "yaml.SafeLoader",
    "yaml.CSafeLoader",
    "yaml.BaseLoader",
    "yaml.CBaseLoader",
];
const NATIVE_LOADERS: &[&str] = &[
    "ctypes.CDLL",
    "ctypes.PyDLL",
    "ctypes.WinDLL",
    "ctypes.OleDLL",
    "ctypes.cdll.LoadLibrary",
    "ctypes.windll.LoadLibrary",
    "ctypes.pydll.LoadLibrary",
    "ctypes.util.find_library",
];
const DESTRUCTIVE: &[&str] = &[
    "remove",
    "unlink",
    "rmdir",
    "removedirs",
    "rename",
    "renames",
    "replace",
    "chmod",
    "lchmod",
    "fchmod",
    "chown",
    "lchown",
    "fchown",
    "kill",
    "killpg",
    "truncate",
    "ftruncate",
];
const SQL_SINKS: &[&str] = &["execute", "executemany", "executescript", "raw"];
const STAR_DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "pty",
    "builtins",
    "pickle",
    "marshal",
    "ctypes",
];
const DANGEROUS_MODULE_KEYS: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "builtins",
    "__builtins__",
    "pty",
    "ctypes",
    "importlib",
];
const INTROSPECTION_ATTRS: &[&str] = &["__subclasses__", "__globals__"];
const DANGEROUS_CALLABLE_NAMES: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "__import__",
    "pty.spawn",
    "commands.getoutput",
    "commands.getstatusoutput",
    "asyncio.create_subprocess_shell",
    "asyncio.create_subprocess_exec",
    "platform.popen",
    "pickle.loads",
    "pickle.load",
    "_pickle.loads",
    "_pickle.load",
    "cPickle.loads",
    "cPickle.load",
    "dill.loads",
    "dill.load",
    "marshal.loads",
    "marshal.load",
];

/// One finding produced by an inline rule (before false-positive filters run).
#[derive(Clone)]
pub struct InlineFinding {
    /// Pattern id / matched qualified name.
    pub rule_id: String,
    /// Short name.
    pub name: String,
    /// Scan group.
    pub group: RuleGroup,
    /// Vulnerability category.
    pub category: Category,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// CWE id.
    pub cwe: &'static str,
    /// Optional OWASP mapping.
    pub owasp: Option<&'static str>,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub column: u32,
    /// Description (never contains a secret value).
    pub message: String,
    /// Suggested remediation.
    pub remediation: String,
    /// Internal matched text (never serialized on the public finding).
    pub matched: String,
    /// Secret literal value when this is a secret finding (internal only).
    pub secret_value: Option<String>,
}

#[allow(clippy::missing_fields_in_debug)] // reason: `matched`/`secret_value` can hold secret material and are redacted.
impl std::fmt::Debug for InlineFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InlineFinding")
            .field("rule_id", &self.rule_id)
            .field("group", &self.group)
            .field("category", &self.category)
            .field("severity", &self.severity)
            .field("line", &self.line)
            .field("column", &self.column)
            .field("message", &self.message)
            .finish_non_exhaustive()
    }
}

/// Result of the inline analyses over one buffer.
#[derive(Debug, Clone, Default)]
pub struct InlineOutcome {
    /// Findings.
    pub findings: Vec<InlineFinding>,
    /// Degradation reasons (for example the AST budget).
    pub degraded_reasons: Vec<String>,
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn all_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).collect()
}

fn start_line_col(node: Node<'_>) -> (u32, u32) {
    let point = node.start_position();
    (
        u32::try_from(point.row + 1).unwrap_or(u32::MAX),
        u32::try_from(point.column + 1).unwrap_or(u32::MAX),
    )
}

fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

fn parse_python(source: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let language = tree_sitter::Language::new(tree_sitter_python::LANGUAGE);
    parser.set_language(&language).ok()?;
    parser.parse(source, None)
}

static SQL_KEYWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:select|insert|update|delete|drop|create|alter|replace|merge|truncate|union)\b",
    )
    .expect("SQL keyword regex compiles")
});

fn is_dangerous_callable(q: &str) -> bool {
    let (module, attr) = q.rsplit_once('.').unwrap_or(("", q));
    if OS_MODULES.contains(&module)
        && (attr == "system"
            || attr == "popen"
            || attr.starts_with("exec")
            || attr.starts_with("spawn")
            || attr.starts_with("posix_spawn"))
    {
        return true;
    }
    if module == "subprocess" && SUBPROCESS_FUNCS.contains(&attr) {
        return true;
    }
    DANGEROUS_CALLABLE_NAMES.contains(&q)
}

// ─────────────────────────────────────────────────────────────────────────────
// Expression helpers over tree-sitter Python nodes
// ─────────────────────────────────────────────────────────────────────────────

fn string_is_fstring(node: Node<'_>, source: &str) -> bool {
    for child in all_children(node) {
        if child.kind() == "string_start" {
            return node_text(child, source)
                .chars()
                .any(|c| c == 'f' || c == 'F');
        }
    }
    false
}

fn string_has_interpolation(node: Node<'_>) -> bool {
    all_children(node)
        .into_iter()
        .any(|child| child.kind() == "interpolation")
}

/// A plain string (or implicit concatenation of plain strings) — a Python `Constant str`.
fn is_plain_string_literal(node: Node<'_>, source: &str) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "string" => !string_is_fstring(node, source) && !string_has_interpolation(node),
        "concatenated_string" => {
            let children: Vec<Node<'_>> = named_children(node);
            !children.is_empty()
                && children.iter().all(|child| {
                    child.kind() == "string"
                        && !string_is_fstring(*child, source)
                        && !string_has_interpolation(*child)
                })
        }
        _ => false,
    }
}

/// A Python `JoinedStr` (f-string), with or without interpolation.
fn is_joined_string(node: Node<'_>, source: &str) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "string" => string_is_fstring(node, source) || string_has_interpolation(node),
        "concatenated_string" => named_children(node).iter().any(|child| {
            child.kind() == "string"
                && (string_is_fstring(*child, source) || string_has_interpolation(*child))
        }),
        _ => false,
    }
}

fn decode_string_literal(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
        index += 1;
    }
    let rest = text.get(index..)?;
    let quote_len = if rest.starts_with("\"\"\"") || rest.starts_with("'''") {
        3
    } else if rest.starts_with('"') || rest.starts_with('\'') {
        1
    } else {
        return None;
    };
    let inner = rest.get(quote_len..rest.len().saturating_sub(quote_len))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn string_literal_value(node: Node<'_>, source: &str) -> Option<String> {
    let node = unwrap_parens(node);
    match node.kind() {
        "string" => {
            if string_is_fstring(node, source) || string_has_interpolation(node) {
                None
            } else {
                decode_string_literal(node_text(node, source))
            }
        }
        "concatenated_string" => {
            let mut out = String::new();
            for child in named_children(node) {
                if child.kind() != "string"
                    || string_is_fstring(child, source)
                    || string_has_interpolation(child)
                {
                    return None;
                }
                out.push_str(&decode_string_literal(node_text(child, source))?);
            }
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

fn is_literal_argv(node: Option<Node<'_>>, source: &str) -> bool {
    let Some(node) = node else {
        return false;
    };
    let node = unwrap_parens(node);
    if is_plain_string_literal(node, source) {
        return true;
    }
    if node.kind() == "list" || node.kind() == "tuple" {
        return named_children(node)
            .iter()
            .filter(|child| child.kind() != "comment")
            .all(|child| is_plain_string_literal(*child, source));
    }
    false
}

fn add_leaves<'a>(node: Node<'a>, source: &str) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "binary_operator"
            && current
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, source) == "+")
        {
            if let Some(right) = current.child_by_field_name("right") {
                stack.push(right);
            }
            if let Some(left) = current.child_by_field_name("left") {
                stack.push(left);
            }
        } else {
            out.push(current);
        }
    }
    out
}

fn has_any_argument(call: Node<'_>) -> bool {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    named_children(arguments)
        .into_iter()
        .any(|child| child.kind() != "comment")
}

/// A string built from non-literal parts: f-string with interpolation, `+`, `%`, `.format`.
fn tainted_string_build(node: Node<'_>, source: &str) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "string" => string_has_interpolation(node),
        "concatenated_string" => named_children(node)
            .iter()
            .any(|child| child.kind() == "string" && string_has_interpolation(*child)),
        "binary_operator" => {
            let op = node
                .child_by_field_name("operator")
                .map_or("", |operator| node_text(operator, source));
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            if op == "%" {
                return (is_plain_string_literal(left, source) || is_joined_string(left, source))
                    && !is_plain_string_literal(right, source);
            }
            if op == "+" {
                let leaves = add_leaves(node, source);
                let has_literal = leaves.iter().any(|leaf| {
                    is_plain_string_literal(*leaf, source) || is_joined_string(*leaf, source)
                });
                let has_non_literal = leaves
                    .iter()
                    .any(|leaf| !is_plain_string_literal(*leaf, source));
                return has_literal && has_non_literal;
            }
            false
        }
        "call" => {
            let Some(function) = node.child_by_field_name("function") else {
                return false;
            };
            if function.kind() != "attribute" {
                return false;
            }
            let attr = function
                .child_by_field_name("attribute")
                .map_or("", |attr| node_text(attr, source));
            let Some(object) = function.child_by_field_name("object") else {
                return false;
            };
            attr == "format" && is_plain_string_literal(object, source) && has_any_argument(node)
        }
        _ => false,
    }
}

fn literal_text(node: Node<'_>, source: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "string_content" {
            parts.push(node_text(current, source).to_owned());
        }
        let children = named_children(current);
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    parts.join(" ")
}

fn is_sql_build(node: Node<'_>, source: &str) -> bool {
    tainted_string_build(node, source) && SQL_KEYWORD.is_match(&literal_text(node, source))
}

fn aug_add_is_sql_build(right: Node<'_>, source: &str) -> bool {
    let leaves = add_leaves(right, source);
    let has_literal = leaves
        .iter()
        .any(|leaf| is_plain_string_literal(*leaf, source) || is_joined_string(*leaf, source));
    has_literal && SQL_KEYWORD.is_match(&literal_text(right, source))
}

// ─────────────────────────────────────────────────────────────────────────────
// Alias resolver
// ─────────────────────────────────────────────────────────────────────────────

struct Resolver<'a> {
    source: &'a str,
    aliases: HashMap<String, String>,
    sql_built: HashSet<String>,
    imported_modules: HashSet<String>,
    star_modules: Vec<String>,
    memo: HashMap<usize, Option<String>>,
}

fn bare_name(ident: &str, resolver: &Resolver<'_>) -> String {
    let q = if let Some(q) = resolver.aliases.get(ident) {
        q.clone()
    } else {
        let mut found = None;
        for module in &resolver.star_modules {
            let candidate = format!("{module}.{ident}");
            if is_dangerous_callable(&candidate) {
                found = Some(candidate);
                break;
            }
        }
        found.unwrap_or_else(|| ident.to_owned())
    };
    q.strip_prefix("builtins.").map_or(q.clone(), str::to_owned)
}

fn qualname_node(
    node: Node<'_>,
    resolver: &mut Resolver<'_>,
    depth: usize,
    memo: bool,
) -> Option<String> {
    if depth > MAX_QUALNAME_PARTS {
        return None;
    }
    let key = node.id();
    if memo && let Some(cached) = resolver.memo.get(&key) {
        return cached.clone();
    }
    let computed = compute_qualname(node, resolver, depth, memo);
    let computed = computed.filter(|name| name.matches('.').count() < MAX_QUALNAME_PARTS);
    if memo {
        resolver.memo.insert(key, computed.clone());
    }
    computed
}

fn compute_qualname(
    node: Node<'_>,
    resolver: &mut Resolver<'_>,
    depth: usize,
    memo: bool,
) -> Option<String> {
    if depth > MAX_QUALNAME_PARTS {
        return None;
    }
    if node.kind() == "parenthesized_expression" {
        return node
            .named_child(0)
            .and_then(|inner| qualname_node(inner, resolver, depth + 1, memo));
    }
    match node.kind() {
        "identifier" => Some(bare_name(node_text(node, resolver.source), resolver)),
        "attribute" => {
            let object = node.child_by_field_name("object")?;
            let attribute = node.child_by_field_name("attribute")?;
            let base = qualname_node(object, resolver, depth + 1, memo)?;
            let attr = node_text(attribute, resolver.source);
            if (base == "builtins" || base == "__builtins__") && attr != "__dict__" {
                Some(attr.to_owned())
            } else {
                Some(format!("{base}.{attr}"))
            }
        }
        "call" => {
            let function = node.child_by_field_name("function")?;
            let name = qualname_node(function, resolver, depth + 1, memo)?;
            if matches!(
                name.as_str(),
                "importlib.import_module"
                    | "__import__"
                    | "importlib.__import__"
                    | "sys.modules.get"
            ) {
                let first = positional_arg(node, 0, resolver.source)?;
                return string_literal_value(first, resolver.source);
            }
            None
        }
        "subscript" => {
            let value = node.child_by_field_name("value")?;
            if qualname_node(value, resolver, depth + 1, memo).as_deref() == Some("sys.modules") {
                let key = node.child_by_field_name("subscript")?;
                return string_literal_value(key, resolver.source);
            }
            None
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines)] // reason: one bounded resolver/analysis pass kept together.
fn build_resolver<'a>(nodes: &[Node<'_>], source: &'a str) -> Resolver<'a> {
    let mut resolver = Resolver {
        source,
        aliases: HashMap::new(),
        sql_built: HashSet::new(),
        imported_modules: HashSet::new(),
        star_modules: Vec::new(),
        memo: HashMap::new(),
    };
    let mut assignments: Vec<Node<'_>> = Vec::new();
    for &node in nodes {
        match node.kind() {
            "import_statement" => {
                for child in named_children(node) {
                    match child.kind() {
                        "aliased_import" => {
                            let (Some(name_node), Some(alias_node)) = (
                                child.child_by_field_name("name"),
                                child.child_by_field_name("alias"),
                            ) else {
                                continue;
                            };
                            let name = node_text(name_node, source).to_owned();
                            let alias = node_text(alias_node, source).to_owned();
                            if let Some(top) = name.split('.').next() {
                                resolver.imported_modules.insert(top.to_owned());
                            }
                            resolver.aliases.insert(alias, name);
                        }
                        "dotted_name" => {
                            let name = node_text(child, source).to_owned();
                            if let Some(top) = name.split('.').next() {
                                resolver.imported_modules.insert(top.to_owned());
                                resolver
                                    .aliases
                                    .entry(top.to_owned())
                                    .or_insert_with(|| top.to_owned());
                            }
                        }
                        _ => {}
                    }
                }
            }
            "import_from_statement" => {
                let Some(module_node) = node.child_by_field_name("module_name") else {
                    continue;
                };
                if module_node.kind() == "relative_import" {
                    continue;
                }
                let module = node_text(module_node, source).to_owned();
                if let Some(top) = module.split('.').next() {
                    resolver.imported_modules.insert(top.to_owned());
                }
                let wildcard = named_children(node)
                    .iter()
                    .any(|child| child.kind() == "wildcard_import");
                if wildcard {
                    resolver.star_modules.push(module);
                    continue;
                }
                let mut cursor = node.walk();
                let names: Vec<Node<'_>> =
                    node.children_by_field_name("name", &mut cursor).collect();
                for name_node in names {
                    if name_node.kind() == "aliased_import" {
                        let (Some(orig), Some(alias)) = (
                            name_node.child_by_field_name("name"),
                            name_node.child_by_field_name("alias"),
                        ) else {
                            continue;
                        };
                        let orig_text = node_text(orig, source);
                        let alias_text = node_text(alias, source);
                        resolver
                            .aliases
                            .insert(alias_text.to_owned(), format!("{module}.{orig_text}"));
                    } else {
                        let orig_text = node_text(name_node, source);
                        let key = orig_text.rsplit('.').next().unwrap_or(orig_text).to_owned();
                        resolver
                            .aliases
                            .insert(key, format!("{module}.{orig_text}"));
                    }
                }
            }
            "assignment" => {
                assignments.push(node);
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    continue;
                };
                if left.kind() == "identifier" && is_sql_build(right, source) {
                    resolver
                        .sql_built
                        .insert(node_text(left, source).to_owned());
                }
            }
            "augmented_assignment" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    continue;
                };
                if left.kind() != "identifier" {
                    continue;
                }
                let operator = node
                    .child_by_field_name("operator")
                    .map_or("", |op| node_text(op, source));
                if operator == "+" && aug_add_is_sql_build(right, source) {
                    resolver
                        .sql_built
                        .insert(node_text(left, source).to_owned());
                }
            }
            "named_expression" => {
                let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) else {
                    continue;
                };
                if name.kind() == "identifier" && is_sql_build(value, source) {
                    resolver
                        .sql_built
                        .insert(node_text(name, source).to_owned());
                }
            }
            _ => {}
        }
    }
    for _ in 0..2 {
        for &assign in &assignments {
            let (Some(left), Some(right)) = (
                assign.child_by_field_name("left"),
                assign.child_by_field_name("right"),
            ) else {
                continue;
            };
            if left.kind() != "identifier" {
                continue;
            }
            let name = node_text(left, source).to_owned();
            if matches!(right.kind(), "identifier" | "attribute") {
                let qualified = qualname_node(right, &mut resolver, 0, false);
                if let Some(q) = qualified
                    && q != name
                {
                    resolver.aliases.insert(name, q);
                }
            }
        }
    }
    resolver
}

// ─────────────────────────────────────────────────────────────────────────────
// Call / reference checks
// ─────────────────────────────────────────────────────────────────────────────

fn positional_arg<'a>(call: Node<'a>, index: usize, _source: &str) -> Option<Node<'a>> {
    let arguments = call.child_by_field_name("arguments")?;
    let positional: Vec<Node<'_>> = named_children(arguments)
        .into_iter()
        .filter(|child| child.kind() != "comment" && child.kind() != "keyword_argument")
        .collect();
    positional.get(index).copied().map(unwrap_parens)
}

fn keyword_value<'a>(call: Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    let arguments = call.child_by_field_name("arguments")?;
    for child in named_children(arguments) {
        if child.kind() != "keyword_argument" {
            continue;
        }
        let Some(key) = child.child_by_field_name("name") else {
            continue;
        };
        if node_text(key, source) == name {
            return child.child_by_field_name("value");
        }
    }
    None
}

fn is_falsey_constant(node: Node<'_>, source: &str) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "false" | "none" => true,
        "integer" => node_text(node, source).trim() == "0",
        "identifier" => matches!(node_text(node, source), "False" | "None"),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)] // reason: one small constructor mirroring the Python `_v` helper.
fn push_finding(
    out: &mut Vec<InlineFinding>,
    node: Node<'_>,
    rule_id: String,
    severity: Severity,
    category: Category,
    cwe: &'static str,
    owasp: Option<&'static str>,
    message: String,
    remediation: &str,
) {
    let (line, column) = start_line_col(node);
    out.push(InlineFinding {
        name: rule_id.clone(),
        group: if category == Category::HardcodedCredentials {
            RuleGroup::Secrets
        } else {
            RuleGroup::Patterns
        },
        rule_id: rule_id.clone(),
        category,
        severity,
        confidence: Confidence::High,
        cwe,
        owasp,
        line,
        column,
        message,
        remediation: remediation.to_owned(),
        matched: rule_id,
        secret_value: None,
    });
}

fn push_dynamic_access(
    out: &mut Vec<InlineFinding>,
    node: Node<'_>,
    matched: String,
    message: String,
    remediation: &str,
) {
    push_finding(
        out,
        node,
        matched,
        Severity::Critical,
        Category::DynamicDangerousAccess,
        "CWE-95",
        Some("A03:2021-Injection"),
        message,
        remediation,
    );
}

fn sys_modules_key_finding(
    node: Node<'_>,
    key: Option<Node<'_>>,
    source: &str,
    out: &mut Vec<InlineFinding>,
) {
    if let Some(key_node) = key
        && let Some(value) = string_literal_value(key_node, source)
    {
        let first = value.split('.').next().unwrap_or(&value);
        if DANGEROUS_MODULE_KEYS.contains(&first) {
            push_dynamic_access(
                out,
                node,
                format!("sys.modules['{value}']"),
                format!("Module {value} reached through sys.modules"),
                "Import modules statically",
            );
        }
        return;
    }
    if key.is_some_and(|key_node| {
        key_node.kind() == "identifier" && node_text(key_node, source) == "__name__"
    }) {
        return;
    }
    push_finding(
        out,
        node,
        "sys.modules[<computed>]".to_owned(),
        Severity::High,
        Category::DynamicImport,
        "CWE-95",
        Some("A03:2021-Injection"),
        "Module looked up in sys.modules by a computed name".to_owned(),
        "Import modules statically",
    );
}

#[allow(clippy::too_many_lines)] // reason: one linear check chain mirroring the Python rule table.
fn check_call(
    node: Node<'_>,
    resolver: &mut Resolver<'_>,
    socket_imported: bool,
    source: &str,
    out: &mut Vec<InlineFinding>,
) {
    let function = node.child_by_field_name("function");
    let first = positional_arg(node, 0, source);
    if let Some(function) = function
        && function.kind() == "attribute"
        && let Some(attr_node) = function.child_by_field_name("attribute")
    {
        let attr = node_text(attr_node, source);
        if SQL_SINKS.contains(&attr)
            && let Some(first) = first
        {
            let tainted = tainted_string_build(first, source)
                || (first.kind() == "identifier"
                    && resolver.sql_built.contains(node_text(first, source)));
            if tainted {
                push_finding(
                    out,
                    node,
                    format!("{attr}(<built string>)"),
                    Severity::High,
                    Category::SqlInjection,
                    "CWE-89",
                    Some("A03:2021-Injection"),
                    "SQL query built from non-literal parts (f-string, +, %, .format)".to_owned(),
                    "Use a parameterized query: execute(sql, params)",
                );
            }
        }
    }
    let Some(function) = function else {
        return;
    };
    let Some(q) = qualname_node(function, resolver, 0, true) else {
        return;
    };
    let (module, attr) = q.rsplit_once('.').unwrap_or(("", q.as_str()));

    if OS_MODULES.contains(&module)
        && (attr == "system"
            || attr == "popen"
            || attr.starts_with("exec")
            || attr.starts_with("spawn")
            || attr.starts_with("posix_spawn"))
    {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::Critical,
            Category::ProcessExecution,
            "CWE-78",
            Some("A03:2021-Injection"),
            format!("OS process execution: {q}"),
            "Do not spawn processes from validated code",
        );
    } else if matches!(
        q.as_str(),
        "pty.spawn"
            | "commands.getoutput"
            | "commands.getstatusoutput"
            | "asyncio.create_subprocess_shell"
            | "platform.popen"
    ) {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::Critical,
            Category::ProcessExecution,
            "CWE-78",
            Some("A03:2021-Injection"),
            format!("Shell / pseudo-terminal execution: {q}"),
            "Do not spawn shells from validated code",
        );
    } else if (module == "subprocess" && SUBPROCESS_FUNCS.contains(&attr))
        || q == "asyncio.create_subprocess_exec"
    {
        let shell = keyword_value(node, "shell", source);
        let shell_on = shell.is_some_and(|value| !is_falsey_constant(value, source));
        let argv = first.or_else(|| keyword_value(node, "args", source));
        let (severity, description) =
            if shell_on || attr == "getoutput" || attr == "getstatusoutput" {
                (Severity::Critical, format!("Shell command execution: {q}"))
            } else if !is_literal_argv(argv, source) {
                (
                    Severity::High,
                    format!("Process execution with a non-literal command: {q}"),
                )
            } else {
                (Severity::Medium, format!("Process execution: {q}"))
            };
        push_finding(
            out,
            node,
            q.clone(),
            severity,
            Category::ProcessExecution,
            "CWE-78",
            Some("A03:2021-Injection"),
            description,
            "Avoid shell=True; pass a fixed argv list",
        );
    } else if OS_MODULES.contains(&module) && attr == "dup2" {
        if socket_imported {
            push_finding(
                out,
                node,
                q.clone(),
                Severity::Critical,
                Category::ReverseShell,
                "CWE-78",
                Some("A03:2021-Injection"),
                "os.dup2 with a socket in scope: reverse-shell stdio redirection".to_owned(),
                "Do not redirect process stdio to a network socket",
            );
        } else {
            push_finding(
                out,
                node,
                q.clone(),
                Severity::Medium,
                Category::ProcessExecution,
                "CWE-78",
                Some("A03:2021-Injection"),
                "File descriptor redirection (os.dup2)".to_owned(),
                "Review stdio redirection",
            );
        }
    } else if (OS_MODULES.contains(&module) && DESTRUCTIVE.contains(&attr))
        || matches!(q.as_str(), "shutil.rmtree" | "shutil.move" | "shutil.chown")
    {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::High,
            Category::DestructiveOsCall,
            "CWE-73",
            Some("A01:2021-Broken Access Control"),
            format!("Destructive filesystem / process operation: {q}"),
            "Do not delete, move or re-permission files from validated code",
        );
    } else if OS_MODULES.contains(&module) && (attr == "fork" || attr == "forkpty") {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::Medium,
            Category::ProcessExecution,
            "CWE-78",
            Some("A03:2021-Injection"),
            format!("Process fork: {q}"),
            "Avoid forking from validated code",
        );
    } else if matches!(q.as_str(), "eval" | "exec" | "compile") {
        let literal = first.is_some_and(|value| is_plain_string_literal(value, source));
        push_finding(
            out,
            node,
            format!("{q}()"),
            if literal {
                Severity::High
            } else {
                Severity::Critical
            },
            Category::CodeExecution,
            "CWE-95",
            Some("A03:2021-Injection"),
            format!(
                "Dynamic code execution: {q}{}",
                if literal {
                    ""
                } else {
                    " of a non-literal argument"
                }
            ),
            &format!("Avoid {q}() in validated code"),
        );
    } else if matches!(
        q.as_str(),
        "__import__" | "importlib.import_module" | "importlib.__import__"
    ) {
        if !first.is_some_and(|value| is_plain_string_literal(value, source)) {
            push_finding(
                out,
                node,
                format!("{q}(<computed>)"),
                Severity::High,
                Category::DynamicImport,
                "CWE-95",
                Some("A03:2021-Injection"),
                "Dynamic import of a computed module name".to_owned(),
                "Import modules statically",
            );
        }
    } else if q == "sys.modules.get" {
        sys_modules_key_finding(node, first, source, out);
    } else if matches!(q.as_str(), "getattr" | "setattr" | "delattr" | "vars")
        && let Some(target_node) = first
    {
        let target = qualname_node(target_node, resolver, 0, true);
        let second = positional_arg(node, 1, source);
        let literal_name = second.and_then(|value| string_literal_value(value, source));
        let target_is_builtins = matches!(target.as_deref(), Some("builtins" | "__builtins__"));
        let harmless_literal = q == "getattr"
            && literal_name.as_deref().is_some_and(|name| {
                if name.starts_with("__") {
                    return false;
                }
                let callable = if target_is_builtins {
                    name.to_owned()
                } else {
                    format!("{}.{name}", target.as_deref().unwrap_or(""))
                };
                if is_dangerous_callable(&callable) {
                    return false;
                }
                !(target.as_deref() == Some("sys") && name == "modules")
            });
        let target_dangerous = target
            .as_deref()
            .is_some_and(|name| DANGEROUS_ATTR_TARGETS.contains(&name));
        if target_dangerous && !harmless_literal {
            let target_name = target.as_deref().unwrap_or("");
            push_dynamic_access(
                out,
                node,
                format!("{q}({target_name}, ...)"),
                format!("Dynamic attribute access on {target_name}"),
                "Use direct, reviewable attribute access",
            );
        }
    } else if DESERIALIZERS.contains(&q.as_str()) {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::High,
            Category::InsecureDeserialization,
            "CWE-502",
            Some("A08:2021-Software and Data Integrity Failures"),
            format!("Unsafe deserialization: {q}"),
            "Deserialize untrusted data with a safe format (json, yaml.safe_load)",
        );
    } else if matches!(q.as_str(), "yaml.load" | "yaml.load_all") {
        let loader =
            keyword_value(node, "Loader", source).or_else(|| positional_arg(node, 1, source));
        let safe = loader
            .and_then(|loader| qualname_node(loader, resolver, 0, true))
            .is_some_and(|name| YAML_SAFE_LOADERS.contains(&name.as_str()));
        if !safe {
            push_finding(
                out,
                node,
                q.clone(),
                Severity::High,
                Category::InsecureDeserialization,
                "CWE-502",
                Some("A08:2021-Software and Data Integrity Failures"),
                format!("{q} without SafeLoader can construct arbitrary objects"),
                "Use yaml.safe_load",
            );
        }
    } else if NATIVE_LOADERS.contains(&q.as_str())
        || module == "ctypes.cdll"
        || module == "ctypes.windll"
    {
        push_finding(
            out,
            node,
            q.clone(),
            Severity::High,
            Category::NativeCode,
            "CWE-94",
            Some("A08:2021-Software and Data Integrity Failures"),
            format!("Native library loading: {q}"),
            "Do not load native libraries from validated code",
        );
    }
}

fn is_store_position(node: Node<'_>) -> bool {
    let mut current = node;
    for _ in 0..64 {
        let Some(parent) = current.parent() else {
            return false;
        };
        match parent.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                if parent.child_by_field_name("left").is_some_and(|left| {
                    left.start_byte() <= node.start_byte() && node.end_byte() <= left.end_byte()
                }) {
                    return true;
                }
            }
            "delete_statement" | "as_pattern_target" => return true,
            "named_expression"
                if parent
                    .child_by_field_name("name")
                    .is_some_and(|name| name.id() == node.id()) =>
            {
                return true;
            }
            _ => {}
        }
        current = parent;
    }
    false
}

fn identifier_is_non_reference(node: Node<'_>, call_funcs: &HashSet<usize>) -> bool {
    if call_funcs.contains(&node.id()) {
        return true;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "attribute" => parent
            .child_by_field_name("attribute")
            .is_some_and(|attr| attr.id() == node.id()),
        "keyword_argument" => parent
            .child_by_field_name("name")
            .is_some_and(|name| name.id() == node.id()),
        "default_parameter" | "typed_default_parameter" => parent
            .child_by_field_name("name")
            .is_some_and(|name| name.id() == node.id()),
        "typed_parameter" => parent.child_by_field_name("type").is_none_or(|ty| {
            !(ty.start_byte() <= node.start_byte() && node.end_byte() <= ty.end_byte())
        }),
        "except_clause" => parent.child_by_field_name("alias").is_some_and(|alias| {
            alias.start_byte() <= node.start_byte() && node.end_byte() <= alias.end_byte()
        }),
        "import_statement"
        | "import_from_statement"
        | "aliased_import"
        | "dotted_name"
        | "global_statement"
        | "nonlocal_statement"
        | "function_definition"
        | "class_definition"
        | "parameters"
        | "lambda_parameters"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "as_pattern_target" => true,
        _ => false,
    }
}

fn check_reference(
    node: Node<'_>,
    resolver: &mut Resolver<'_>,
    call_funcs: &HashSet<usize>,
    source: &str,
    out: &mut Vec<InlineFinding>,
) {
    if node.kind() == "attribute"
        && let Some(attr_node) = node.child_by_field_name("attribute")
    {
        let attr = node_text(attr_node, source);
        if INTROSPECTION_ATTRS.contains(&attr) {
            push_dynamic_access(
                out,
                node,
                format!(".{attr}"),
                format!("Object-graph introspection ({attr}) reaches arbitrary classes/globals"),
                "Do not walk the object graph from validated code",
            );
            return;
        }
        if attr == "__dict__"
            && let Some(object) = node.child_by_field_name("object")
            && let Some(base) = qualname_node(object, resolver, 0, true)
            && NAMESPACE_DICT_TARGETS.contains(&base.as_str())
        {
            push_dynamic_access(
                out,
                node,
                format!("{base}.__dict__"),
                format!("Namespace lookup on {base}: reaches its callables by name"),
                "Use direct, reviewable attribute access",
            );
            return;
        }
    }
    if call_funcs.contains(&node.id()) || is_store_position(node) {
        return;
    }
    let q = qualname_node(node, resolver, 0, true);
    if let Some(q) = q
        && is_dangerous_callable(&q)
    {
        push_dynamic_access(
            out,
            node,
            q.clone(),
            format!("Dangerous callable {q} used as a value (aliased, stored or passed)"),
            &format!("Do not reference {q} from validated code"),
        );
    }
}

fn check_subscript(
    node: Node<'_>,
    resolver: &mut Resolver<'_>,
    source: &str,
    out: &mut Vec<InlineFinding>,
) {
    let Some(value) = node.child_by_field_name("value") else {
        return;
    };
    let base = qualname_node(value, resolver, 0, true);
    if base.as_deref() == Some("sys.modules") {
        let key = node.child_by_field_name("subscript");
        sys_modules_key_finding(node, key, source, out);
    } else if base.as_deref().is_some_and(|name| {
        matches!(
            name,
            "__builtins__" | "builtins" | "__builtins__.__dict__" | "builtins.__dict__"
        )
    }) {
        let name = base.as_deref().unwrap_or("builtins");
        push_dynamic_access(
            out,
            node,
            format!("{name}[...]"),
            "Builtins looked up by name".to_owned(),
            "Use direct, reviewable names",
        );
    }
}

fn collect_nodes(root: Node<'_>, max_nodes: usize) -> Result<Vec<Node<'_>>, ()> {
    let mut nodes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_named() {
            nodes.push(node);
            if nodes.len() > max_nodes {
                return Err(());
            }
        }
        let children = all_children(node);
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    Ok(nodes)
}

fn budget_violation(limit: usize) -> InlineOutcome {
    InlineOutcome {
        findings: vec![InlineFinding {
            rule_id: AST_BUDGET_PATTERN.to_owned(),
            name: "Python AST node budget exceeded".to_owned(),
            group: RuleGroup::Patterns,
            category: Category::AnalysisIncomplete,
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe: "CWE-400",
            owasp: None,
            line: 1,
            column: 1,
            message: format!("Module exceeds {limit} AST nodes: alias/call analysis did not run"),
            remediation: "Validate smaller units of code".to_owned(),
            matched: AST_BUDGET_PATTERN.to_owned(),
            secret_value: None,
        }],
        degraded_reasons: vec![format!(
            "AST work budget exceeded: module exceeds {limit} AST nodes; alias/call analysis did not run"
        )],
    }
}

/// Flag dangerous Python calls and callables, resolving import aliases.
///
/// Past `max_nodes` non-anonymous AST nodes the only finding is [`AST_BUDGET_PATTERN`].
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded resolver/analysis pass kept together.
pub fn analyze_python_calls(code: &str, _path: &str, max_nodes: usize) -> InlineOutcome {
    let Some(tree) = parse_python(code) else {
        return InlineOutcome::default();
    };
    let root = tree.root_node();
    if root.has_error() {
        // A syntactically invalid module has no reliable AST: skip call rules.
        return InlineOutcome::default();
    }
    let Ok(nodes) = collect_nodes(root, max_nodes) else {
        return budget_violation(max_nodes);
    };
    let mut resolver = build_resolver(&nodes, code);
    let socket_imported = resolver.imported_modules.contains("socket");
    let mut call_funcs: HashSet<usize> = HashSet::new();
    for &node in &nodes {
        if node.kind() == "call"
            && let Some(function) = node.child_by_field_name("function")
        {
            call_funcs.insert(function.id());
        }
    }
    let mut out = Vec::new();
    for &node in nodes.iter().rev() {
        match node.kind() {
            "call" => check_call(node, &mut resolver, socket_imported, code, &mut out),
            "attribute" => check_reference(node, &mut resolver, &call_funcs, code, &mut out),
            "identifier" => {
                if !identifier_is_non_reference(node, &call_funcs) {
                    // Reuse reference logic for bare identifiers.
                    if !is_store_position(node) {
                        let q = qualname_node(node, &mut resolver, 0, true);
                        if let Some(q) = q
                            && is_dangerous_callable(&q)
                        {
                            push_dynamic_access(
                                &mut out,
                                node,
                                q.clone(),
                                format!(
                                    "Dangerous callable {q} used as a value (aliased, stored or passed)"
                                ),
                                &format!("Do not reference {q} from validated code"),
                            );
                        }
                    }
                }
            }
            "subscript" => check_subscript(node, &mut resolver, code, &mut out),
            "import_from_statement" => {
                let Some(module_node) = node.child_by_field_name("module_name") else {
                    continue;
                };
                if module_node.kind() == "relative_import" {
                    continue;
                }
                let module = node_text(module_node, code);
                let wildcard = named_children(node)
                    .iter()
                    .any(|child| child.kind() == "wildcard_import");
                if wildcard && STAR_DANGEROUS_MODULES.contains(&module) {
                    push_finding(
                        &mut out,
                        node,
                        format!("from {module} import *"),
                        Severity::High,
                        Category::DynamicDangerousAccess,
                        "CWE-95",
                        Some("A03:2021-Injection"),
                        format!(
                            "Star import binds {module}'s process/code-execution callables under bare names"
                        ),
                        &format!("Import the names you use from {module} explicitly"),
                    );
                }
            }
            _ => {}
        }
    }
    out.sort_by_key(|finding| finding.line);
    InlineOutcome {
        findings: out,
        degraded_reasons: Vec::new(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Generic high-entropy secrets
// ─────────────────────────────────────────────────────────────────────────────

/// Credential-named assignment, optional annotation, then a quoted 16..512-char literal.
///
/// The Python original uses atomic groups (`(?>...)`); Rust's `regex` engine is linear-time by
/// construction, so plain bounded runs are safe without them.
static ASSIGN_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.]{0,63})["']?[ \t]*(?::[ \t]*[A-Za-z_.\[\] |]{0,40})?[ \t]*[:=][ \t]*[rbuRBU]?["']([^"'\s]{16,512})["']"#,
    )
    .expect("assignment literal regex compiles")
});
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:key|token|secret|passw(?:or)?d|credential|auth)")
        .expect("secret name regex compiles")
});

fn shannon_entropy(value: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in value.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = f64::from(u32::try_from(total).unwrap_or(u32::MAX));
    counts
        .values()
        .map(|&count| {
            let probability = f64::from(u32::try_from(count).unwrap_or(u32::MAX)) / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Find credential-named assignments of long, high-entropy, mixed-class literals.
///
/// Bounded to [`MAX_SECRET_MATCHES`] matches per buffer; the value is never echoed into the
/// finding's public message.
#[must_use]
pub fn generic_secret_violations(code: &str) -> InlineOutcome {
    let mut findings = Vec::new();
    let mut line: usize = 1;
    let mut line_pos: usize = 0;
    for caps in ASSIGN_LITERAL.captures_iter(code).take(MAX_SECRET_MATCHES) {
        let (Some(name_match), Some(value_match)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let name = name_match.as_str();
        let value = value_match.as_str();
        if !SECRET_NAME.is_match(name) {
            continue;
        }
        let has_alpha = value.chars().any(char::is_alphabetic);
        let has_digit = value.chars().any(|c| c.is_ascii_digit());
        if !(has_alpha && has_digit) || shannon_entropy(value) < MIN_ENTROPY_BITS {
            continue;
        }
        let start = name_match.start();
        line += code
            .get(line_pos..start)
            .unwrap_or("")
            .matches('\n')
            .count();
        line_pos = start;
        let line_start = code
            .get(..start)
            .and_then(|prefix| prefix.rfind('\n'))
            .map_or(0, |index| index + 1);
        findings.push(InlineFinding {
            rule_id: "generic_high_entropy_secret".to_owned(),
            name: "High-entropy hardcoded secret".to_owned(),
            group: RuleGroup::Secrets,
            category: Category::HardcodedCredentials,
            severity: Severity::High,
            confidence: Confidence::Medium,
            cwe: "CWE-798",
            owasp: Some("A07:2021-Identification and Authentication Failures"),
            line: u32::try_from(line).unwrap_or(u32::MAX),
            column: u32::try_from(start.saturating_sub(line_start) + 1).unwrap_or(u32::MAX),
            message: format!("High-entropy literal assigned to credential-named '{name}'"),
            remediation: "Load secrets from the environment or a secret store".to_owned(),
            matched: value.to_owned(),
            secret_value: Some(value.to_owned()),
        });
    }
    InlineOutcome {
        findings,
        degraded_reasons: Vec::new(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Python SQL constant-interpolation proof
// ─────────────────────────────────────────────────────────────────────────────

/// Constants proven from a module AST (used by the SQL constant-interpolation filter).
#[derive(Debug, Clone, Default)]
pub struct SqlConstants {
    /// Module-level names bound exactly once to a literal/constant container.
    pub constants: HashSet<String>,
    /// Safe builtin call names that the module never rebinds (`int`, `float`, `len`).
    pub safe_calls: HashSet<String>,
}

static DYNAMIC_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bimport\s+\*|\b(?:globals|vars|exec|import_module|__import__)\s*\(|\bsys\s*\.\s*modules\b",
    )
    .expect("dynamic binding regex compiles")
});

#[allow(clippy::too_many_lines)] // reason: one bounded resolver/analysis pass kept together.
fn collect_binding_names(root: Node<'_>, source: &str, bindings: &mut HashMap<String, usize>) {
    let mut stack = VecDeque::new();
    stack.push_back(root);
    while let Some(node) = stack.pop_front() {
        let mut is_binding = false;
        if node.kind() == "identifier" {
            if is_store_position(node) {
                is_binding = true;
            } else if let Some(parent) = node.parent() {
                match parent.kind() {
                    "function_definition"
                    | "class_definition"
                    | "default_parameter"
                    | "typed_default_parameter" => {
                        is_binding = parent
                            .child_by_field_name("name")
                            .is_some_and(|name| name.id() == node.id());
                    }
                    "global_statement"
                    | "nonlocal_statement"
                    | "list_splat_pattern"
                    | "dictionary_splat_pattern"
                    | "as_pattern_target"
                    | "parameters"
                    | "lambda_parameters" => is_binding = true,
                    "typed_parameter" => {
                        // The parameter name is the identifier child; annotations are in `type`.
                        let in_type = parent.child_by_field_name("type").is_some_and(|ty| {
                            ty.start_byte() <= node.start_byte() && node.end_byte() <= ty.end_byte()
                        });
                        is_binding = !in_type;
                    }
                    _ => {}
                }
            }
        }
        if is_binding {
            *bindings
                .entry(node_text(node, source).to_owned())
                .or_insert(0) += 1;
        }
        let children = all_children(node);
        for child in children.into_iter().rev() {
            stack.push_front(child);
        }
    }
    // Imports bind their alias/original name; walk import nodes once more.
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_statement" => {
                for child in named_children(node) {
                    match child.kind() {
                        "aliased_import" => {
                            if let Some(alias) = child.child_by_field_name("alias") {
                                *bindings
                                    .entry(node_text(alias, source).to_owned())
                                    .or_insert(0) += 1;
                            }
                        }
                        "dotted_name" => {
                            let name = node_text(child, source);
                            let top = name.split('.').next().unwrap_or(name);
                            *bindings.entry(top.to_owned()).or_insert(0) += 1;
                        }
                        _ => {}
                    }
                }
            }
            "import_from_statement" => {
                for child in named_children(node) {
                    match child.kind() {
                        "aliased_import" => {
                            if let Some(alias) = child.child_by_field_name("alias") {
                                *bindings
                                    .entry(node_text(alias, source).to_owned())
                                    .or_insert(0) += 1;
                            }
                        }
                        "dotted_name" => {
                            let name = node_text(child, source);
                            let key = name.rsplit('.').next().unwrap_or(name);
                            *bindings.entry(key.to_owned()).or_insert(0) += 1;
                        }
                        _ => {}
                    }
                }
            }
            "except_clause" => {
                if let Some(alias) = node.child_by_field_name("alias") {
                    if alias.kind() == "identifier" {
                        *bindings
                            .entry(node_text(alias, source).to_owned())
                            .or_insert(0) += 1;
                    } else {
                        for inner in named_children(alias) {
                            if inner.kind() == "identifier" {
                                *bindings
                                    .entry(node_text(inner, source).to_owned())
                                    .or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for child in all_children(node) {
            stack.push(child);
        }
    }
}

fn is_str_container(node: Node<'_>, source: &str, inside_frozenset: bool) -> bool {
    let node = unwrap_parens(node);
    let container_ok = if inside_frozenset {
        matches!(node.kind(), "tuple" | "list" | "set")
    } else {
        node.kind() == "tuple"
    };
    if container_ok {
        return named_children(node)
            .iter()
            .filter(|child| child.kind() != "comment")
            .all(|child| is_plain_string_literal(*child, source));
    }
    if node.kind() == "call" {
        let Some(function) = node.child_by_field_name("function") else {
            return false;
        };
        if function.kind() != "identifier" || node_text(function, source) != "frozenset" {
            return false;
        }
        let arguments = node.child_by_field_name("arguments");
        let Some(arguments) = arguments else {
            return true;
        };
        let children = named_children(arguments);
        if children
            .iter()
            .any(|child| child.kind() == "keyword_argument")
        {
            return false;
        }
        let positional: Vec<Node<'_>> = children
            .into_iter()
            .filter(|child| child.kind() != "comment")
            .collect();
        return positional.len() <= 1
            && positional
                .iter()
                .all(|arg| is_str_container(*arg, source, true));
    }
    false
}

/// `(constant names, safe builtin calls)` proven from a module's AST.
///
/// A name is constant only if it is bound exactly once in the whole file, by a module-level
/// `NAME = <literal or tuple/frozenset of string literals>`. Returns `None` when the source does
/// not parse or uses dynamic bindings (`import *`, `globals(`, `vars(`, `setattr(`, `exec(`,
/// `import_module(`, `__import__(`, `sys.modules`).
#[must_use]
pub fn module_constants(source: &str) -> Option<SqlConstants> {
    if DYNAMIC_BINDING.is_match(source) {
        return None;
    }
    let tree = parse_python(source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut bindings: HashMap<String, usize> = HashMap::new();
    collect_binding_names(root, source, &mut bindings);
    let mut constants = HashSet::new();
    for stmt in named_children(root) {
        let stmt = if stmt.kind() == "expression_statement" {
            let Some(inner) = stmt.named_child(0) else {
                continue;
            };
            inner
        } else {
            stmt
        };
        if stmt.kind() != "assignment" {
            continue;
        }
        if stmt.child_by_field_name("type").is_some() {
            continue;
        }
        let (Some(left), Some(right)) = (
            stmt.child_by_field_name("left"),
            stmt.child_by_field_name("right"),
        ) else {
            continue;
        };
        if left.kind() != "identifier" {
            continue;
        }
        let name = node_text(left, source);
        if bindings.get(name).copied().unwrap_or(0) != 1 {
            continue;
        }
        let literal = match right.kind() {
            "string" | "concatenated_string" => is_plain_string_literal(right, source),
            "integer" => true,
            _ => false,
        };
        if literal || is_str_container(right, source, false) {
            constants.insert(name.to_owned());
        }
    }
    let safe_calls = ["int", "float", "len"]
        .into_iter()
        .filter(|name| !bindings.contains_key(*name))
        .map(str::to_owned)
        .collect();
    Some(SqlConstants {
        constants,
        safe_calls,
    })
}

fn dedent(text: &str) -> String {
    let min_indent = text
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.chars().take_while(|c| *c == ' ' || *c == '\t').count())
        .min()
        .unwrap_or(0);
    text.split('\n')
        .map(|line| {
            let mut out = String::new();
            let mut skipped = 0;
            let mut rest = line;
            while skipped < min_indent {
                if let Some(stripped) = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('\t')) {
                    rest = stripped;
                    skipped += 1;
                } else {
                    break;
                }
            }
            out.push_str(rest);
            out
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_statement(text: &str) -> Option<(tree_sitter::Tree, String)> {
    let source = dedent(text);
    let candidates = [source.clone(), format!("{}\n    pass\n", source.trim_end())];
    for candidate in candidates {
        if let Some(tree) = parse_python(&candidate)
            && !tree.root_node().has_error()
        {
            return Some((tree, candidate));
        }
    }
    None
}

fn is_constant_expr(node: Node<'_>, source: &str, constants: &SqlConstants) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "identifier" => constants.constants.contains(node_text(node, source)),
        "call" => node
            .child_by_field_name("function")
            .is_some_and(|function| {
                function.kind() == "identifier"
                    && constants.safe_calls.contains(node_text(function, source))
            }),
        _ => false,
    }
}

fn interpolation_is_constant(node: Node<'_>, source: &str, constants: &SqlConstants) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "interpolation" {
            let Some(expression) = current.child_by_field_name("expression") else {
                return false;
            };
            if !is_constant_expr(expression, source, constants) {
                return false;
            }
            if let Some(spec) = current.child_by_field_name("format_specifier") {
                let mut nested = vec![spec];
                while let Some(item) = nested.pop() {
                    if item.kind() == "interpolation" {
                        let Some(inner) = item.child_by_field_name("expression") else {
                            return false;
                        };
                        if !is_constant_expr(inner, source, constants) {
                            return false;
                        }
                    }
                    for child in named_children(item) {
                        nested.push(child);
                    }
                }
            }
        }
        for child in named_children(current) {
            stack.push(child);
        }
    }
    true
}

fn joined_string_is_constant(node: Node<'_>, source: &str, constants: &SqlConstants) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "interpolation" {
            let Some(expression) = current.child_by_field_name("expression") else {
                return false;
            };
            if !is_constant_expr(expression, source, constants) {
                return false;
            }
            if let Some(spec) = current.child_by_field_name("format_specifier") {
                if !interpolation_is_constant(spec, source, constants) {
                    return false;
                }
                continue;
            }
        }
        for child in named_children(current) {
            stack.push(child);
        }
    }
    true
}

/// True when `statement` has at least one `.execute`/`.executemany`/`.executescript` call and
/// every such call takes either a constant string or an f-string whose interpolations are all
/// constants PROVEN from `proven`.
#[must_use]
pub fn statement_is_constant(statement: &str, proven: Option<&SqlConstants>) -> bool {
    let Some(proven) = proven else {
        return false;
    };
    let Some((tree, source)) = parse_statement(statement) else {
        return false;
    };
    let source = source.as_str();
    let root = tree.root_node();
    let mut stack = vec![root];
    let mut query_nodes: Vec<Node<'_>> = Vec::new();
    while let Some(node) = stack.pop() {
        if node.kind() == "call"
            && let Some(function) = node.child_by_field_name("function")
            && function.kind() == "attribute"
            && let Some(attr) = function.child_by_field_name("attribute")
            && matches!(
                node_text(attr, source),
                "execute" | "executemany" | "executescript"
            )
        {
            if let Some(first) = positional_arg(node, 0, source) {
                query_nodes.push(first);
            } else {
                // A sink call with no positional query cannot be proven constant.
                query_nodes.push(node);
            }
        }
        for child in named_children(node) {
            stack.push(child);
        }
    }
    if query_nodes.is_empty() {
        return false;
    }
    let mut saw_fstring = false;
    for query in query_nodes {
        if is_plain_string_literal(query, source) {
            continue;
        }
        if is_joined_string(query, source) {
            if !joined_string_is_constant(query, source, proven) {
                return false;
            }
            saw_fstring = true;
        } else {
            return false;
        }
    }
    saw_fstring
}

/// True when every `.execute(...)` in `statement` takes an f-string whose interpolations are
/// all constants proven from `module_source` (the whole file).
#[must_use]
pub fn sql_interpolates_only_constants(statement: &str, module_source: &str) -> bool {
    let proven = module_constants(module_source);
    statement_is_constant(statement, proven.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_is_shannon_bits_per_char() {
        assert!(shannon_entropy("aaaaaaaa") < 0.001);
        assert!(shannon_entropy("q8Zr2LxP0vN7kT4wB9mC") >= MIN_ENTROPY_BITS);
    }

    #[test]
    fn generic_secret_flags_high_entropy_and_skips_low_entropy() {
        let flag = generic_secret_violations("MY_API_TOKEN = \"q8Zr2LxP0vN7kT4wB9mC\"\n");
        assert_eq!(flag.findings.len(), 1);
        assert_eq!(flag.findings[0].rule_id, "generic_high_entropy_secret");
        assert!(!flag.findings[0].message.contains("q8Zr2"));
        let low = generic_secret_violations("cache_key = \"user_profile_settings\"\n");
        assert_eq!(low.findings.len(), 0);
    }

    #[test]
    fn python_alias_resolution_flags_aliased_calls() {
        let code = "import os as o\no.system(cmd)\nfrom subprocess import Popen as P\nP(cmd)\n";
        let out = analyze_python_calls(code, "x.py", MAX_AST_NODES);
        let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"os.system"), "{ids:?}");
        assert!(ids.contains(&"subprocess.Popen"), "{ids:?}");
    }

    #[test]
    fn python_clean_controls_do_not_fire() {
        let out = analyze_python_calls(
            "import yaml\ncfg = yaml.safe_load(text)\nfrom os import path as pj\np = pj.join(a, b)\n",
            "x.py",
            MAX_AST_NODES,
        );
        assert!(out.findings.is_empty(), "{:?}", out.findings);
    }

    #[test]
    fn ast_budget_returns_only_budget_finding() {
        let code = "f(a)\n".repeat(2_000);
        let out = analyze_python_calls(&code, "x.py", 100);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule_id, AST_BUDGET_PATTERN);
        assert_eq!(out.degraded_reasons.len(), 1);
    }

    #[test]
    fn sql_constant_interpolation_is_proven_from_module() {
        let module = "META = \"t\"\nLIMIT = 5\nCOLS = (\"id\", \"name\")\n";
        assert!(sql_interpolates_only_constants(
            "cur.execute(f\"SELECT * FROM {META} LIMIT {LIMIT}\")",
            &format!("{module}cur.execute(f\"SELECT * FROM {{META}} LIMIT {{LIMIT}}\")\n")
        ));
        let code = "T = input()\ncur.execute(f\"SELECT * FROM {T}\")\n";
        assert!(!sql_interpolates_only_constants(
            "cur.execute(f\"SELECT * FROM {T}\")",
            code
        ));
    }
}
