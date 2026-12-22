//! Python client call extraction via tree-sitter.
//!
//! Translates the reference `src/parsers/client_parser.py` semantics: `self.submit_job`/
//! `self.poll_job`/`self._request` helpers, verb-first private helpers, `httpx` client variables,
//! generic `obj.get/post/...` receivers, `proxy.forward_request`, wrapper SDK calls, local
//! URL/payload variable resolution and response field reads.
//!
//! An unresolvable dynamic path or prefix is never dropped silently and never adjudicated as a
//! failure: it is returned as an [`OpaqueCall`] so the check layer reports a WARN.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::contracts::types::ClientCall;

/// A call that was recognised as HTTP but whose dynamic path/prefix could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueCall {
    /// Source file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Enclosing function name.
    pub caller: String,
    /// Check kind (`path_unresolved`, `path_dynamic`, ...).
    pub kind: String,
    /// Human explanation.
    pub message: String,
    /// HTTP method if known.
    pub method: Option<String>,
    /// Path if recoverable.
    pub path: Option<String>,
}

/// Python client parse output.
#[derive(Debug, Clone, Default)]
pub struct ParsedClients {
    /// Extracted calls.
    pub calls: Vec<ClientCall>,
    /// Opaque/dynamic calls (WARN, never FAIL).
    pub opaque: Vec<OpaqueCall>,
}

const HTTPX_METHODS: &[&str] = &["get", "post", "put", "delete", "patch", "head", "options"];
const HTTPX_EXPLICIT: &[&str] = &["stream", "request"];
const HTTPX_CLASSES: &[&str] = &["AsyncClient", "Client"];
const CLIENT_FACTORIES: &[&str] = &["_get_http_client", "_get_client"];
const TRANSPORT_KWARGS: &[&str] = &[
    "headers",
    "timeout",
    "params",
    "cookies",
    "auth",
    "follow_redirects",
    "verify",
    "proxies",
    "proxy",
    "base_url",
    "cert",
    "trust_env",
    "extensions",
];

static SELF_BASE_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:self\.)?_?(?:base_url|base|url)$").unwrap_or_else(|_| fallback_regex())
});
static SERVICE_BASE_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:_base_url|_url)$")
        .unwrap_or_else(|_| fallback_regex())
});
static PATH_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[{:]([A-Za-z_]\w*)").unwrap_or_else(|_| fallback_regex()));
static PEP758: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\s*except\s+)(\w[\w.,\s]+\w)(\s*:)").unwrap_or_else(|_| fallback_regex())
});

fn fallback_regex() -> Regex {
    Regex::new("$^").unwrap_or_else(|_| panic!("empty regex is valid"))
}

/// Rewrite PEP 758 bare multi-except clauses (`except A, B:`) into `except (A, B):` so the
/// Python 3.12 tree-sitter grammar does not flag Python 3.14 code as a syntax error.
#[must_use]
pub fn tolerate_pep758(source: &str) -> String {
    PEP758
        .replace_all(source, |caps: &regex::Captures<'_>| {
            let whole = caps.get(0).map_or("", |m| m.as_str());
            let body = caps.get(2).map_or("", |m| m.as_str());
            if body.contains(',') && !body.contains('(') {
                let lead = caps.get(1).map_or("", |m| m.as_str());
                let trail = caps.get(3).map_or("", |m| m.as_str());
                let mut out = String::with_capacity(whole.len() + 2);
                out.push_str(lead);
                out.push('(');
                out.push_str(body);
                out.push(')');
                out.push_str(trail);
                out
            } else {
                whole.to_owned()
            }
        })
        .into_owned()
}

/// Report a Python syntax error from tree-sitter, returning `(line, message)`.
#[must_use]
pub fn syntax_error(source: &str) -> Option<(u32, String)> {
    let sanitised = tolerate_pep758(source);
    let mut parser = Parser::new();
    let language = tree_sitter::Language::new(tree_sitter_python::LANGUAGE);
    if parser.set_language(&language).is_err() {
        return Some((1, "python parser unavailable".to_owned()));
    }
    let tree = parser.parse(sanitised.as_bytes(), None)?;
    let root = tree.root_node();
    if !root.has_error() {
        return None;
    }
    let mut node = root;
    // Descend to the first error/missing node.
    loop {
        let mut next = None;
        let count = node.child_count();
        for index in 0..count {
            if let Some(child) = node.child(index)
                && (child.is_error() || child.is_missing() || child.has_error())
            {
                next = Some(child);
                break;
            }
        }
        match next {
            Some(child) if child.kind() == "ERROR" || child.is_missing() || child.is_error() => {
                let line = u32::try_from(child.start_position().row + 1).unwrap_or(u32::MAX);
                let snippet = text(child, sanitised.as_bytes());
                let snippet: String = snippet.chars().take(120).collect();
                let message = if child.is_missing() {
                    {
                        let kind = child.kind();
                        format!("syntax error: missing {kind}")
                    }
                } else if snippet.trim().is_empty() {
                    "syntax error".to_owned()
                } else {
                    {
                        let snippet = snippet.trim();
                        format!("syntax error near `{snippet}`")
                    }
                };
                return Some((line, message));
            }
            Some(child) => node = child,
            None => {
                return Some((
                    1,
                    "syntax error (tree-sitter reported an error node)".to_owned(),
                ));
            }
        }
    }
}

fn parse_tree(source: &str) -> Option<tree_sitter::Tree> {
    let sanitised = tolerate_pep758(source);
    let mut parser = Parser::new();
    let language = tree_sitter::Language::new(tree_sitter_python::LANGUAGE);
    if parser.set_language(&language).is_err() {
        return None;
    }
    parser.parse(sanitised.as_bytes(), None)
}

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte().min(source.len());
    if start > end {
        return "";
    }
    std::str::from_utf8(&source[start..end]).unwrap_or("")
}

fn line_of(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX)
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if let Some(child) = node.named_child(index) {
            out.push(child);
        }
    }
    out
}

fn all_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            out.push(child);
        }
    }
    out
}

/// Extract a Python string/f-string value with placeholders preserved.
///
/// Returns `(value, had_interpolation)`.
fn extract_string(node: Node<'_>, source: &[u8]) -> Option<(String, bool)> {
    if node.kind() != "string" {
        return None;
    }
    let mut parts = String::new();
    let mut is_fstring = false;
    let mut has_start = false;
    for child in all_children(node) {
        match child.kind() {
            "string_start" => {
                has_start = true;
                let start = text(child, source);
                if start.starts_with('f') || start.starts_with('F') {
                    is_fstring = true;
                }
            }
            "string_content" => parts.push_str(text(child, source)),
            "interpolation" => {
                is_fstring = true;
                parts.push_str(text(child, source));
            }
            _ => {}
        }
    }
    if !has_start && parts.is_empty() {
        return None;
    }
    Some((parts, is_fstring))
}

/// Extract a route decorator's static string content (no interpolation).
fn extract_static_string(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut content = String::new();
    let mut has_start = false;
    for child in all_children(node) {
        match child.kind() {
            "string_start" => {
                has_start = true;
                let start = text(child, source);
                if start.starts_with('f') || start.starts_with('F') {
                    return None;
                }
            }
            "string_content" => content.push_str(text(child, source)),
            "interpolation" => return None,
            _ => {}
        }
    }
    if has_start || !content.is_empty() {
        Some(content)
    } else {
        None
    }
}

fn get_positional_args(call_node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    all_children(args)
        .into_iter()
        .filter(|child| {
            !matches!(
                child.kind(),
                "(" | ")" | "," | "keyword_argument" | "dictionary_splat" | "comment"
            )
        })
        .collect()
}

fn keyword_arg<'a>(call_node: Node<'a>, name: &str, source: &[u8]) -> Option<Node<'a>> {
    let args = call_node.child_by_field_name("arguments")?;
    for child in all_children(args) {
        if child.kind() != "keyword_argument" {
            continue;
        }
        let key = child
            .child_by_field_name("name")
            .or_else(|| named_children(child).into_iter().next())?;
        if text(key, source) == name {
            return child
                .child_by_field_name("value")
                .or_else(|| named_children(child).into_iter().nth(1));
        }
    }
    None
}

fn has_kwarg(call_node: Node<'_>, name: &str, source: &[u8]) -> bool {
    if let Some(args) = call_node.child_by_field_name("arguments") {
        for child in all_children(args) {
            if child.kind() != "keyword_argument" {
                continue;
            }
            if let Some(key) = child
                .child_by_field_name("name")
                .or_else(|| named_children(child).into_iter().next())
                && text(key, source) == name
            {
                return true;
            }
        }
    }
    false
}

fn has_dict_splat(call_node: Node<'_>) -> bool {
    call_node
        .child_by_field_name("arguments")
        .is_some_and(|args| {
            all_children(args)
                .iter()
                .any(|c| c.kind() == "dictionary_splat")
        })
}

fn has_raw_body_kwarg(call_node: Node<'_>, source: &[u8]) -> bool {
    ["content", "data", "files"]
        .iter()
        .any(|name| has_kwarg(call_node, name, source))
}

fn find_string_assignment(node: Node<'_>, var_name: &str, source: &[u8]) -> Option<(String, bool)> {
    if node.kind() == "assignment" {
        let left = node.child_by_field_name("left");
        let right = node.child_by_field_name("right");
        if let (Some(left), Some(right)) = (left, right)
            && left.kind() == "identifier"
            && text(left, source) == var_name
            && right.kind() == "string"
        {
            return extract_string(right, source);
        }
    }
    for child in named_children(node) {
        if let Some(found) = find_string_assignment(child, var_name, source) {
            return Some(found);
        }
    }
    None
}

fn find_module_constant(root: Node<'_>, var_name: &str, source: &[u8]) -> Option<(String, bool)> {
    for stmt in named_children(root) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        for child in named_children(stmt) {
            if child.kind() != "assignment" {
                continue;
            }
            let left = child.child_by_field_name("left");
            let right = child.child_by_field_name("right");
            if let (Some(left), Some(right)) = (left, right)
                && left.kind() == "identifier"
                && text(left, source) == var_name
                && right.kind() == "string"
            {
                return extract_string(right, source);
            }
        }
    }
    None
}

fn resolve_path_arg(
    arg: Node<'_>,
    body: Node<'_>,
    root: Node<'_>,
    source: &[u8],
) -> Option<(String, String, bool)> {
    if let Some((value, dynamic)) = extract_string(arg, source) {
        return Some((value, "literal".to_owned(), dynamic));
    }
    if arg.kind() == "identifier" {
        let name = text(arg, source);
        if let Some((value, dynamic)) = find_string_assignment(body, name, source) {
            return Some((value, "variable".to_owned(), dynamic));
        }
        if let Some((value, dynamic)) = find_module_constant(root, name, source) {
            return Some((value, "variable".to_owned(), dynamic));
        }
    }
    None
}

/// Split a raw path into `(path, base_url_var, base_url_source)`.
fn split_base_url(path: &str) -> (String, Option<String>, &'static str) {
    if path.starts_with('/') {
        return (path.to_owned(), None, "absent");
    }
    if let Some(rest_after_open) = path.strip_prefix('{')
        && let Some(close) = rest_after_open.find('}')
    {
        let expr = rest_after_open[..close].trim();
        let rest = &rest_after_open[close + 1..];
        let mut path = if rest.starts_with('/') {
            rest.to_owned()
        } else if rest.is_empty() {
            String::new()
        } else {
            format!("/{rest}")
        };
        if path.is_empty() {
            "/".clone_into(&mut path);
        }
        if SELF_BASE_URL.is_match(expr) {
            return (path, None, "absent");
        }
        if SERVICE_BASE_URL.is_match(expr) {
            return (path, Some(expr.to_owned()), "resolved");
        }
        return (path, None, "unresolved");
    }
    for anchor in ["/api/", "/_internal/"] {
        if let Some(index) = path.find(anchor) {
            return (path[index..].to_owned(), None, "unresolved");
        }
    }
    (path.to_owned(), None, "unresolved")
}

fn extract_dict_keys(dict_node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut keys = Vec::new();
    for child in named_children(dict_node) {
        if child.kind() != "pair" {
            continue;
        }
        let key_node = named_children(child).into_iter().next();
        if let Some(key_node) = key_node
            && let Some((key, _)) = extract_string(key_node, source)
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    keys
}

fn find_dict_literal_keys(body: Node<'_>, var_name: &str, source: &[u8]) -> Vec<String> {
    let mut keys = Vec::new();
    collect_dict_keys(body, var_name, source, &mut keys);
    keys
}

fn collect_dict_keys(node: Node<'_>, var_name: &str, source: &[u8], keys: &mut Vec<String>) {
    match node.kind() {
        "function_definition" | "async_function_definition" | "class_definition" | "lambda" => {
            return;
        }
        "assignment" => {
            let left = node.child_by_field_name("left");
            let right = node.child_by_field_name("right");
            if let Some(left) = left {
                if left.kind() == "identifier"
                    && text(left, source) == var_name
                    && let Some(right) = right
                    && right.kind() == "dictionary"
                {
                    for key in extract_dict_keys(right, source) {
                        if !keys.contains(&key) {
                            keys.push(key);
                        }
                    }
                }
                if left.kind() == "subscript" {
                    let obj = left
                        .child_by_field_name("value")
                        .or_else(|| named_children(left).into_iter().next());
                    let subscript = left
                        .child_by_field_name("subscript")
                        .or_else(|| named_children(left).into_iter().nth(1));
                    if let (Some(obj), Some(subscript)) = (obj, subscript)
                        && obj.kind() == "identifier"
                        && text(obj, source) == var_name
                        && let Some((key, _)) = extract_string(subscript, source)
                        && !keys.contains(&key)
                    {
                        keys.push(key);
                    }
                }
            }
        }
        _ => {}
    }
    for child in named_children(node) {
        collect_dict_keys(child, var_name, source, keys);
    }
}

fn extract_kwarg_dict_fields(
    call_node: Node<'_>,
    kwarg: &str,
    body: Node<'_>,
    source: &[u8],
) -> Vec<String> {
    let Some(value_node) = keyword_arg(call_node, kwarg, source) else {
        return Vec::new();
    };
    if value_node.kind() == "dictionary" {
        return extract_dict_keys(value_node, source);
    }
    if value_node.kind() == "identifier" {
        return find_dict_literal_keys(body, text(value_node, source), source);
    }
    Vec::new()
}

fn extract_query_params(
    call_node: Node<'_>,
    path: &str,
    body: Node<'_>,
    source: &[u8],
) -> (Vec<String>, bool) {
    let mut params = Vec::new();
    if let Some((_, query)) = path.split_once('?') {
        for part in query.split('&') {
            let name = part.split_once('=').map_or(part, |(name, _)| name).trim();
            if !name.is_empty() && !params.iter().any(|p| p == name) {
                params.push(name.to_owned());
            }
        }
    }
    let mut opaque = false;
    if let Some(value_node) = keyword_arg(call_node, "params", source) {
        match value_node.kind() {
            "dictionary" => {
                for key in extract_dict_keys(value_node, source) {
                    if !params.contains(&key) {
                        params.push(key);
                    }
                }
            }
            "identifier" => {
                let keys = find_dict_literal_keys(body, text(value_node, source), source);
                if keys.is_empty() && text(value_node, source) != "None" {
                    opaque = true;
                }
                for key in keys {
                    if !params.contains(&key) {
                        params.push(key);
                    }
                }
            }
            _ => {
                if text(value_node, source) != "None" {
                    opaque = true;
                }
            }
        }
    }
    (params, opaque)
}

fn find_param_type(func_node: Node<'_>, source: &[u8], var_name: &str) -> Option<String> {
    let params = func_node.child_by_field_name("parameters")?;
    for child in named_children(params) {
        if !matches!(child.kind(), "typed_parameter" | "typed_default_parameter") {
            continue;
        }
        let mut name_node = None;
        let mut type_node = None;
        for sub in named_children(child) {
            if sub.kind() == "identifier" && name_node.is_none() {
                name_node = Some(sub);
            } else if sub.kind() == "type" {
                type_node = Some(sub);
            }
        }
        if let (Some(name), Some(ty)) = (name_node, type_node)
            && text(name, source) == var_name
        {
            return Some(text(ty, source).to_owned());
        }
    }
    None
}

fn detect_model_dump_var(call_node: Node<'_>, source: &[u8]) -> Option<String> {
    let value_node = keyword_arg(call_node, "json", source)?;
    let call = if value_node.kind() == "await" {
        named_children(value_node)
            .into_iter()
            .find(|child| child.kind() == "call")
    } else if value_node.kind() == "call" {
        Some(value_node)
    } else {
        None
    }?;
    let func = call.child_by_field_name("function")?;
    if func.kind() != "attribute" {
        return None;
    }
    let attr = func
        .child_by_field_name("attribute")
        .or_else(|| named_children(func).into_iter().last())?;
    let obj = func
        .child_by_field_name("object")
        .or_else(|| named_children(func).into_iter().next())?;
    if matches!(text(attr, source), "model_dump" | "dict") {
        Some(text(obj, source).to_owned())
    } else {
        None
    }
}

fn resolve_payload_model(
    call_node: Node<'_>,
    func_node: Node<'_>,
    source: &[u8],
) -> Option<String> {
    let var = detect_model_dump_var(call_node, source)?;
    find_param_type(func_node, source, &var)
}

fn find_model_dump_assignment(
    func_node: Node<'_>,
    source: &[u8],
    var_name: &str,
) -> Option<String> {
    let body = func_node.child_by_field_name("body")?;
    for stmt in named_children(body) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        for expr in named_children(stmt) {
            if expr.kind() != "assignment" {
                continue;
            }
            let left = expr.child_by_field_name("left");
            let right = expr.child_by_field_name("right");
            if let (Some(left), Some(right)) = (left, right)
                && text(left, source) == var_name
                && right.kind() == "call"
            {
                let func = right.child_by_field_name("function");
                if let Some(func) = func
                    && func.kind() == "attribute"
                {
                    let attr = func
                        .child_by_field_name("attribute")
                        .or_else(|| named_children(func).into_iter().last());
                    let obj = func
                        .child_by_field_name("object")
                        .or_else(|| named_children(func).into_iter().next());
                    if let (Some(attr), Some(obj)) = (attr, obj)
                        && matches!(text(attr, source), "model_dump" | "dict")
                    {
                        return find_param_type(func_node, source, text(obj, source));
                    }
                }
            }
        }
    }
    None
}

fn resolve_data_payload_model(
    call_node: Node<'_>,
    func_node: Node<'_>,
    source: &[u8],
) -> Option<String> {
    let value_node = keyword_arg(call_node, "data", source)?;
    match value_node.kind() {
        "call" => {
            let func = value_node.child_by_field_name("function")?;
            if func.kind() != "attribute" {
                return None;
            }
            let attr = func
                .child_by_field_name("attribute")
                .or_else(|| named_children(func).into_iter().last())?;
            let obj = func
                .child_by_field_name("object")
                .or_else(|| named_children(func).into_iter().next())?;
            if matches!(text(attr, source), "model_dump" | "dict") {
                find_param_type(func_node, source, text(obj, source))
            } else {
                None
            }
        }
        "identifier" => find_model_dump_assignment(func_node, source, text(value_node, source)),
        _ => None,
    }
}

fn find_httpx_vars(body: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut vars = Vec::new();
    collect_httpx_vars(body, source, &mut vars);
    vars
}

fn collect_httpx_vars(node: Node<'_>, source: &[u8], vars: &mut Vec<String>) {
    match node.kind() {
        "with_statement" => {
            for child in named_children(node) {
                if child.kind() == "with_clause" {
                    for item in named_children(child) {
                        if item.kind() == "with_item"
                            && let Some(alias) = httpx_with_item_alias(item, source)
                            && !vars.contains(&alias)
                        {
                            vars.push(alias);
                        }
                    }
                }
            }
        }
        "with_item" => {
            if let Some(alias) = httpx_with_item_alias(node, source)
                && !vars.contains(&alias)
            {
                vars.push(alias);
            }
        }
        "assignment" => {
            let left = node.child_by_field_name("left");
            let right = node.child_by_field_name("right");
            if let (Some(left), Some(right)) = (left, right)
                && left.kind() == "identifier"
                && right.kind() == "call"
                && is_httpx_client_call(right, source)
                && !vars.contains(&text(left, source).to_owned())
            {
                vars.push(text(left, source).to_owned());
            }
        }
        _ => {}
    }
    for child in named_children(node) {
        collect_httpx_vars(child, source, vars);
    }
}

fn is_httpx_client_call(call_node: Node<'_>, source: &[u8]) -> bool {
    let Some(func) = call_node.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "attribute" {
        return false;
    }
    let obj = func
        .child_by_field_name("object")
        .or_else(|| named_children(func).into_iter().next());
    let attr = func
        .child_by_field_name("attribute")
        .or_else(|| named_children(func).into_iter().last());
    match (obj, attr) {
        (Some(obj), Some(attr)) => {
            text(obj, source) == "httpx" && HTTPX_CLASSES.contains(&text(attr, source))
        }
        _ => false,
    }
}

fn httpx_with_item_alias(item: Node<'_>, source: &[u8]) -> Option<String> {
    let mut call = None;
    find_first_call(item, &mut call);
    if let Some(call) = call
        && !is_httpx_client_call(call, source)
    {
        return None;
    }
    for child in named_children(item) {
        if child.kind() == "as_pattern_target" {
            for sub in named_children(child) {
                if sub.kind() == "identifier" {
                    return Some(text(sub, source).to_owned());
                }
            }
        }
        if child.kind() == "as_pattern" {
            for sub in named_children(child) {
                if sub.kind() == "as_pattern_target" {
                    for inner in named_children(sub) {
                        if inner.kind() == "identifier" {
                            return Some(text(inner, source).to_owned());
                        }
                    }
                }
            }
        }
    }
    // Grammar variant: `with httpx.Client() as http:` exposes `alias` as a field or a trailing
    // identifier after the call.
    if let Some(alias) = item.child_by_field_name("alias") {
        for sub in named_children(alias) {
            if sub.kind() == "identifier" {
                return Some(text(sub, source).to_owned());
            }
        }
        if alias.kind() == "identifier" {
            return Some(text(alias, source).to_owned());
        }
    }
    None
}

fn find_first_call<'a>(node: Node<'a>, out: &mut Option<Node<'a>>) {
    if out.is_some() {
        return;
    }
    if node.kind() == "call" {
        *out = Some(node);
        return;
    }
    for child in named_children(node) {
        find_first_call(child, out);
        if out.is_some() {
            return;
        }
    }
}

fn find_wrapper_vars(body: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut vars = Vec::new();
    collect_wrapper_vars(body, source, &mut vars);
    vars
}

fn collect_wrapper_vars(node: Node<'_>, source: &[u8], vars: &mut Vec<String>) {
    if node.kind() == "expression_statement" {
        for child in named_children(node) {
            if child.kind() != "assignment" {
                continue;
            }
            let left = child.child_by_field_name("left");
            let right = child.child_by_field_name("right");
            let (Some(left), Some(mut right)) = (left, right) else {
                continue;
            };
            if left.kind() != "identifier" {
                continue;
            }
            if right.kind() == "await"
                && let Some(call) = named_children(right)
                    .into_iter()
                    .find(|sub| sub.kind() == "call")
            {
                right = call;
            }
            if right.kind() == "call"
                && let Some(func) = right.child_by_field_name("function")
                && func.kind() == "identifier"
                && CLIENT_FACTORIES.contains(&text(func, source))
            {
                let name = text(left, source).to_owned();
                if !vars.contains(&name) {
                    vars.push(name);
                }
            }
        }
    }
    for child in named_children(node) {
        collect_wrapper_vars(child, source, vars);
    }
}

fn call_caller(func_node: Node<'_>, source: &[u8]) -> String {
    func_node
        .child_by_field_name("name")
        .map_or_else(String::new, |name| text(name, source).to_owned())
}

fn snippet(node: Node<'_>, source: &[u8]) -> String {
    let raw = text(node, source);
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(200).collect()
}

fn make_call(
    node: Node<'_>,
    method: &str,
    path: &str,
    caller: &str,
    file: &str,
    source: &[u8],
    body: Node<'_>,
) -> ClientCall {
    let (path, base_url_var, base_url_source) = split_base_url(path);
    let clean_path = path
        .split_once('?')
        .map_or(path.clone(), |(p, _)| p.to_owned());
    let payload_fields = extract_kwarg_dict_fields(node, "json", body, source);
    let has_json =
        has_kwarg(node, "json", source) || has_dict_splat(node) || has_raw_body_kwarg(node, source);
    let payload_model = resolve_payload_model(node, body, source);
    let (query_params, query_params_opaque) = extract_query_params(node, &path, body, source);
    ClientCall {
        method: method.to_uppercase(),
        path: clean_path,
        payload_opaque: has_json && payload_fields.is_empty(),
        payload_fields,
        payload_model,
        query_params,
        query_params_opaque,
        caller: caller.to_owned(),
        file: file.to_owned(),
        line: line_of(node),
        method_source: "literal".to_owned(),
        path_source: "literal".to_owned(),
        base_url_var,
        base_url_source: base_url_source.to_owned(),
        dynamic: false,
        target_url: None,
        response_reads: Vec::new(),
        snippet: snippet(node, source),
    }
}

#[allow(clippy::too_many_lines)] // reason: the reference walker's cases read as one dispatch.
fn parse_function(
    func_node: Node<'_>,
    file: &str,
    source: &[u8],
    root: Node<'_>,
    parsed: &mut ParsedClients,
) {
    let caller = call_caller(func_node, source);
    let Some(body) = func_node.child_by_field_name("body") else {
        return;
    };
    let mut calls: Vec<ClientCall> = Vec::new();
    let mut call_ranges: Vec<(usize, usize, usize)> = Vec::new(); // (start,end,call_index)

    // 1. self.<helper> and self._verb_first helpers.
    collect_self_helper_calls(
        body,
        body,
        root,
        &caller,
        file,
        source,
        &mut calls,
        &mut call_ranges,
        &mut parsed.opaque,
    );

    // 2. httpx client variables (with-context and direct Client() assignment).
    let httpx_vars = find_httpx_vars(body, source);
    if !httpx_vars.is_empty() {
        collect_httpx_calls(
            body,
            body,
            root,
            &caller,
            file,
            source,
            &httpx_vars,
            &mut calls,
            &mut call_ranges,
            &mut parsed.opaque,
        );
    }

    // 3. Generic obj.HTTP_METHOD("/path") / obj.request("VERB", "/path").
    collect_generic_calls(
        body,
        body,
        root,
        &caller,
        file,
        source,
        &mut calls,
        &mut call_ranges,
    );

    // 4. Wrapper client vars (_get_http_client / _get_client) -> @wrapper/<method>.
    let wrapper_vars = find_wrapper_vars(body, source);
    if !wrapper_vars.is_empty() {
        collect_wrapper_calls(body, &caller, file, source, &wrapper_vars, &mut calls);
    }

    // 5. proxy.forward_request(path=..., method=..., service_url=..., data=...).
    collect_proxy_calls(
        body,
        body,
        &caller,
        file,
        source,
        &mut calls,
        &mut call_ranges,
    );

    // Map assigned variables to calls for response field reads before deduplication.
    attach_response_reads(body, source, &call_ranges, &mut calls);

    // Deduplicate by (method, path), preserving first occurrence.
    let mut unique: Vec<ClientCall> = Vec::new();
    for call in calls {
        if let Some(existing) = unique
            .iter_mut()
            .find(|existing| existing.method == call.method && existing.path == call.path)
        {
            for field in call.response_reads {
                if !existing.response_reads.contains(&field) {
                    existing.response_reads.push(field);
                }
            }
        } else {
            unique.push(call);
        }
    }
    parsed.calls.extend(unique);
}

#[allow(clippy::too_many_arguments)] // reason: one traversal carries parser context and output.
#[allow(clippy::too_many_lines)] // reason: the reference helper-call walker reads as one dispatch.
fn collect_self_helper_calls(
    node: Node<'_>,
    body: Node<'_>,
    root: Node<'_>,
    caller: &str,
    file: &str,
    source: &[u8],
    calls: &mut Vec<ClientCall>,
    ranges: &mut Vec<(usize, usize, usize)>,
    opaque: &mut Vec<OpaqueCall>,
) {
    if node.kind() == "call" {
        let func = node.child_by_field_name("function");
        if let Some(func) = func
            && func.kind() == "attribute"
        {
            let idents: Vec<Node<'_>> = all_children(func)
                .into_iter()
                .filter(|c| c.kind() == "identifier")
                .collect();
            if idents.len() >= 2 {
                let obj = text(idents[0], source);
                let method_name = text(idents[idents.len() - 1], source);
                if obj == "self"
                    && (method_name == "submit_job"
                        || method_name == "poll_job"
                        || method_name == "_request"
                        || method_name == "_make_request")
                {
                    let positional = get_positional_args(node);
                    match method_name {
                        "submit_job" | "poll_job" => {
                            let Some(arg) = positional.first().copied() else {
                                opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_unresolved".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) has no positional path argument"
                                    ),
                                    method: None,
                                    path: None,
                                });
                                return;
                            };
                            match resolve_path_arg(arg, body, root, source) {
                                Some((mut path, path_source, dynamic)) => {
                                    if method_name == "poll_job" {
                                        let base = path.trim_end_matches('/');
                                        path = format!("{base}/{{param}}");
                                    }
                                    let http = if method_name == "submit_job" {
                                        "POST"
                                    } else {
                                        "GET"
                                    };
                                    let mut call = make_call(
                                        node, http, &path, caller, file, source, body,
                                    );
                                    call.path_source = path_source;
                                    call.dynamic = dynamic;
                                    let (payload_fields, payload_opaque) =
                                        if method_name == "submit_job" && positional.len() >= 2 {
                                            let arg = positional[1];
                                            let fields = if arg.kind() == "identifier" {
                                                find_dict_literal_keys(body, text(arg, source), source)
                                            } else if arg.kind() == "dictionary" {
                                                extract_dict_keys(arg, source)
                                            } else {
                                                Vec::new()
                                            };
                                            let opaque = fields.is_empty();
                                            (fields, opaque)
                                        } else {
                                            (Vec::new(), false)
                                        };
                                    call.payload_fields = payload_fields;
                                    call.payload_opaque = payload_opaque;
                                    let index = calls.len();
                                    ranges.push((node.start_byte(), node.end_byte(), index));
                                    calls.push(call);
                                }
                                None => opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_unresolved".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) path argument `{}` cannot be resolved statically",
                                        text(arg, source)
                                    ),
                                    method: Some(
                                        if method_name == "submit_job" { "POST" } else { "GET" }
                                            .to_owned(),
                                    ),
                                    path: None,
                                }),
                            }
                        }
                        _ => {
                            if positional.len() < 2 {
                                opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_unresolved".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) has fewer than two positional arguments (method, path)"
                                    ),
                                    method: None,
                                    path: None,
                                });
                                return;
                            }
                            let method_arg = positional[0];
                            let path_arg = positional[1];
                            let Some((method_text, method_dynamic)) =
                                extract_string(method_arg, source)
                            else {
                                opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_unresolved".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) HTTP method argument `{}` is not a string literal",
                                        text(method_arg, source)
                                    ),
                                    method: None,
                                    path: None,
                                });
                                return;
                            };
                            if method_dynamic {
                                opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_dynamic".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) HTTP method is computed at runtime"
                                    ),
                                    method: None,
                                    path: None,
                                });
                                return;
                            }
                            match resolve_path_arg(path_arg, body, root, source) {
                                Some((path, path_source, dynamic)) => {
                                    let mut call = make_call(
                                        node,
                                        &method_text,
                                        &path,
                                        caller,
                                        file,
                                        source,
                                        body,
                                    );
                                    call.path_source = path_source;
                                    call.dynamic = dynamic;
                                    let index = calls.len();
                                    ranges.push((node.start_byte(), node.end_byte(), index));
                                    calls.push(call);
                                }
                                None => opaque.push(OpaqueCall {
                                    file: file.to_owned(),
                                    line: line_of(node),
                                    caller: caller.to_owned(),
                                    kind: "path_unresolved".to_owned(),
                                    message: format!(
                                        "{caller}: self.{method_name}(...) path argument `{}` cannot be resolved statically",
                                        text(path_arg, source)
                                    ),
                                    method: Some(method_text.to_uppercase()),
                                    path: None,
                                }),
                            }
                        }
                    }
                } else if obj == "self" && is_verb_first_private_helper(func, node, source) {
                    let positional = get_positional_args(node);
                    let Some((method_text, _)) = extract_string(positional[0], source) else {
                        return;
                    };
                    match resolve_path_arg(positional[1], body, root, source) {
                        Some((path, path_source, dynamic)) => {
                            let mut call = make_call(
                                node,
                                &method_text,
                                &path,
                                caller,
                                file,
                                source,
                                body,
                            );
                            call.path_source = path_source;
                            call.dynamic = dynamic;
                            let index = calls.len();
                            ranges.push((node.start_byte(), node.end_byte(), index));
                            calls.push(call);
                        }
                        None => opaque.push(OpaqueCall {
                            file: file.to_owned(),
                            line: line_of(node),
                            caller: caller.to_owned(),
                            kind: "path_unresolved".to_owned(),
                            message: format!(
                                "{caller}: self.{method_name}(...) path argument `{}` cannot be resolved statically",
                                text(positional[1], source)
                            ),
                            method: Some(method_text.to_uppercase()),
                            path: None,
                        }),
                    }
                }
            }
        }
    }
    for child in named_children(node) {
        collect_self_helper_calls(
            child, body, root, caller, file, source, calls, ranges, opaque,
        );
    }
}

fn is_verb_first_private_helper(func: Node<'_>, call_node: Node<'_>, source: &[u8]) -> bool {
    let Some(attr) = func.child_by_field_name("attribute").or_else(|| {
        all_children(func)
            .into_iter()
            .rfind(|c| c.kind() == "identifier")
    }) else {
        return false;
    };
    let method_name = text(attr, source);
    if !method_name.starts_with('_') || method_name.starts_with("__") {
        return false;
    }
    let positional = get_positional_args(call_node);
    if positional.len() < 2 {
        return false;
    }
    extract_string(positional[0], source).is_some_and(|(verb, dynamic)| {
        !dynamic && HTTPX_METHODS.contains(&verb.to_lowercase().as_str())
    })
}

#[allow(clippy::too_many_arguments)] // reason: one traversal carries parser context and output.
#[allow(clippy::too_many_lines)] // reason: the reference httpx-call walker reads as one dispatch.
fn collect_httpx_calls(
    node: Node<'_>,
    body: Node<'_>,
    root: Node<'_>,
    caller: &str,
    file: &str,
    source: &[u8],
    httpx_vars: &[String],
    calls: &mut Vec<ClientCall>,
    ranges: &mut Vec<(usize, usize, usize)>,
    opaque: &mut Vec<OpaqueCall>,
) {
    if node.kind() == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "attribute"
    {
        let obj = func
            .child_by_field_name("object")
            .or_else(|| named_children(func).into_iter().next());
        let attr = func
            .child_by_field_name("attribute")
            .or_else(|| named_children(func).into_iter().last());
        if let (Some(obj), Some(attr)) = (obj, attr)
            && obj.kind() == "identifier"
            && httpx_vars.iter().any(|var| var == text(obj, source))
        {
            let method_name = text(attr, source);
            if HTTPX_METHODS.contains(&method_name) {
                let positional = get_positional_args(node);
                let Some(arg) = positional.first().copied() else {
                    opaque.push(OpaqueCall {
                        file: file.to_owned(),
                        line: line_of(node),
                        caller: caller.to_owned(),
                        kind: "path_unresolved".to_owned(),
                        message: format!(
                            "{caller}: httpx .{method_name}() call with no positional URL argument -- cannot determine the path"
                        ),
                        method: Some(method_name.to_uppercase()),
                        path: None,
                    });
                    return;
                };
                match resolve_path_arg(arg, body, root, source) {
                    Some((path, path_source, dynamic)) => {
                        let mut call = make_call(
                            node, method_name, &path, caller, file, source, body,
                        );
                        call.path_source = path_source;
                        call.dynamic = dynamic;
                        let index = calls.len();
                        ranges.push((node.start_byte(), node.end_byte(), index));
                        calls.push(call);
                    }
                    None => opaque.push(OpaqueCall {
                        file: file.to_owned(),
                        line: line_of(node),
                        caller: caller.to_owned(),
                        kind: "path_unresolved".to_owned(),
                        message: format!(
                            "{caller}: could not resolve the path of httpx .{method_name}({}) -- the URL is not a string literal and no local assignment binds it to one",
                            text(arg, source)
                        ),
                        method: Some(method_name.to_uppercase()),
                        path: None,
                    }),
                }
            } else if HTTPX_EXPLICIT.contains(&method_name) {
                let positional = get_positional_args(node);
                if positional.len() < 2 {
                    opaque.push(OpaqueCall {
                        file: file.to_owned(),
                        line: line_of(node),
                        caller: caller.to_owned(),
                        kind: "path_unresolved".to_owned(),
                        message: format!(
                            "{caller}: httpx .{method_name}() call with fewer than two positional arguments -- cannot determine method and path"
                        ),
                        method: None,
                        path: None,
                    });
                    return;
                }
                let (method_text, method_dynamic) =
                    extract_string(positional[0], source).unwrap_or_default();
                if method_dynamic || !HTTPX_METHODS.contains(&method_text.to_lowercase().as_str()) {
                    opaque.push(OpaqueCall {
                        file: file.to_owned(),
                        line: line_of(node),
                        caller: caller.to_owned(),
                        kind: "path_dynamic".to_owned(),
                        message: format!(
                            "{caller}: could not resolve the HTTP method argument `{}` of httpx .{method_name}() to a known HTTP verb",
                            text(positional[0], source)
                        ),
                        method: None,
                        path: None,
                    });
                    return;
                }
                match resolve_path_arg(positional[1], body, root, source) {
                    Some((path, path_source, dynamic)) => {
                        let mut call = make_call(
                            node,
                            &method_text,
                            &path,
                            caller,
                            file,
                            source,
                            body,
                        );
                        call.path_source = path_source;
                        call.dynamic = dynamic;
                        let index = calls.len();
                        ranges.push((node.start_byte(), node.end_byte(), index));
                        calls.push(call);
                    }
                    None => opaque.push(OpaqueCall {
                        file: file.to_owned(),
                        line: line_of(node),
                        caller: caller.to_owned(),
                        kind: "path_unresolved".to_owned(),
                        message: format!(
                            "{caller}: could not resolve the path argument `{}` of httpx .{method_text}(...)",
                            text(positional[1], source)
                        ),
                        method: Some(method_text.to_uppercase()),
                        path: None,
                    }),
                }
            }
        }
    }
    for child in named_children(node) {
        collect_httpx_calls(
            child, body, root, caller, file, source, httpx_vars, calls, ranges, opaque,
        );
    }
}

#[allow(clippy::too_many_arguments)] // reason: one traversal carries parser context and output.
fn collect_generic_calls(
    node: Node<'_>,
    body: Node<'_>,
    root: Node<'_>,
    caller: &str,
    file: &str,
    source: &[u8],
    calls: &mut Vec<ClientCall>,
    ranges: &mut Vec<(usize, usize, usize)>,
) {
    if node.kind() == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "attribute"
    {
        let method_node = func
            .child_by_field_name("attribute")
            .or_else(|| named_children(func).into_iter().last());
        if let Some(method_node) = method_node {
            let method_name = text(method_node, source);
            if HTTPX_METHODS.contains(&method_name) {
                let positional = get_positional_args(node);
                if let Some(arg) = positional.first().copied()
                    && let Some((path, path_source, dynamic)) =
                        resolve_path_arg(arg, body, root, source)
                {
                    let (split_path, _, _) = split_base_url(&path);
                    if split_path.starts_with('/') && !split_path.starts_with("@wrapper/") {
                        let mut call =
                            make_call(node, method_name, &path, caller, file, source, body);
                        call.path_source = path_source;
                        call.dynamic = dynamic;
                        let index = calls.len();
                        ranges.push((node.start_byte(), node.end_byte(), index));
                        calls.push(call);
                    }
                }
            } else if HTTPX_EXPLICIT.contains(&method_name) {
                let positional = get_positional_args(node);
                if positional.len() >= 2
                    && let Some((method_text, method_dynamic)) =
                        extract_string(positional[0], source)
                    && !method_dynamic
                    && HTTPX_METHODS.contains(&method_text.to_lowercase().as_str())
                    && let Some((path, path_source, dynamic)) =
                        resolve_path_arg(positional[1], body, root, source)
                {
                    let (split_path, _, _) = split_base_url(&path);
                    if split_path.starts_with('/') {
                        let mut call =
                            make_call(node, &method_text, &path, caller, file, source, body);
                        call.path_source = path_source;
                        call.dynamic = dynamic;
                        let index = calls.len();
                        ranges.push((node.start_byte(), node.end_byte(), index));
                        calls.push(call);
                    }
                }
            }
        }
    }
    for child in named_children(node) {
        collect_generic_calls(child, body, root, caller, file, source, calls, ranges);
    }
}

fn wrapper_payload_kwarg_names(call_node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(args) = call_node.child_by_field_name("arguments") {
        for child in all_children(args) {
            if child.kind() != "keyword_argument" {
                continue;
            }
            let Some(key) = child
                .child_by_field_name("name")
                .or_else(|| named_children(child).into_iter().next())
            else {
                continue;
            };
            let name = text(key, source);
            if !TRANSPORT_KWARGS.contains(&name) {
                names.push(name.to_owned());
            }
        }
    }
    names
}

fn collect_wrapper_calls(
    node: Node<'_>,
    caller: &str,
    file: &str,
    source: &[u8],
    wrapper_vars: &[String],
    calls: &mut Vec<ClientCall>,
) {
    if node.kind() == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "attribute"
    {
        let obj = func
            .child_by_field_name("object")
            .or_else(|| named_children(func).into_iter().next());
        let attr = func
            .child_by_field_name("attribute")
            .or_else(|| named_children(func).into_iter().last());
        if let (Some(obj), Some(attr)) = (obj, attr)
            && obj.kind() == "identifier"
            && wrapper_vars.iter().any(|var| var == text(obj, source))
        {
            let method_name = text(attr, source);
            if !HTTPX_METHODS.contains(&method_name) {
                let has_json = has_kwarg(node, "json", source);
                let payload_fields = if has_json {
                    // Extract literal json keys without a function body context.
                    keyword_arg(node, "json", source)
                        .filter(|v| v.kind() == "dictionary")
                        .map_or_default(|v| extract_dict_keys(v, source))
                } else {
                    wrapper_payload_kwarg_names(node, source)
                };
                let http_method = if has_json || !payload_fields.is_empty() {
                    "POST"
                } else {
                    "GET"
                };
                let mut call = ClientCall::literal();
                http_method.clone_into(&mut call.method);
                call.path = format!("@wrapper/{method_name}");
                call.payload_opaque = has_json && payload_fields.is_empty();
                call.payload_fields = payload_fields;
                caller.clone_into(&mut call.caller);
                file.clone_into(&mut call.file);
                call.line = line_of(node);
                "inferred".clone_into(&mut call.method_source);
                call.snippet = snippet(node, source);
                calls.push(call);
            }
        }
    }
    for child in named_children(node) {
        collect_wrapper_calls(child, caller, file, source, wrapper_vars, calls);
    }
}

#[allow(clippy::too_many_arguments)] // reason: one traversal carries parser context and output.
fn collect_proxy_calls(
    node: Node<'_>,
    body: Node<'_>,
    caller: &str,
    file: &str,
    source: &[u8],
    calls: &mut Vec<ClientCall>,
    ranges: &mut Vec<(usize, usize, usize)>,
) {
    if node.kind() == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "attribute"
    {
        let attr = func
            .child_by_field_name("attribute")
            .or_else(|| named_children(func).into_iter().last());
        if let Some(attr) = attr
            && matches!(
                text(attr, source),
                "forward_request" | "forward_request_raw"
            )
        {
            let path = keyword_arg(node, "path", source)
                .and_then(|v| extract_string(v, source))
                .map(|(value, _)| value);
            let method = keyword_arg(node, "method", source)
                .and_then(|v| extract_string(v, source))
                .map(|(value, _)| value);
            if let (Some(path), Some(method)) = (path, method) {
                let clean = path
                    .split_once('?')
                    .map_or(path.clone(), |(p, _)| p.to_owned());
                let data_fields = extract_kwarg_dict_fields(node, "data", body, source);
                let data_model = resolve_data_payload_model(node, body, source);
                let has_data = has_kwarg(node, "data", source);
                let target_url =
                    keyword_arg(node, "service_url", source).map(|v| text(v, source).to_owned());
                let mut call = ClientCall::literal();
                call.method = method.to_uppercase();
                call.path = clean;
                call.payload_opaque = has_data && data_fields.is_empty() && data_model.is_none();
                call.payload_fields = data_fields;
                call.payload_model = data_model;
                call.target_url = target_url;
                caller.clone_into(&mut call.caller);
                file.clone_into(&mut call.file);
                call.line = line_of(node);
                call.snippet = snippet(node, source);
                let index = calls.len();
                ranges.push((node.start_byte(), node.end_byte(), index));
                calls.push(call);
            }
        }
    }
    for child in named_children(node) {
        collect_proxy_calls(child, body, caller, file, source, calls, ranges);
    }
}

fn attach_response_reads(
    body: Node<'_>,
    source: &[u8],
    ranges: &[(usize, usize, usize)],
    calls: &mut [ClientCall],
) {
    if ranges.is_empty() || calls.is_empty() {
        return;
    }
    let mut var_to_call: Vec<(String, usize)> = Vec::new();
    for stmt in named_children(body) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        for child in named_children(stmt) {
            if child.kind() != "assignment" {
                continue;
            }
            let left = child.child_by_field_name("left");
            let right = child.child_by_field_name("right");
            let (Some(left), Some(right)) = (left, right) else {
                continue;
            };
            if left.kind() != "identifier" {
                continue;
            }
            let start = right.start_byte();
            let end = right.end_byte();
            for (call_start, call_end, call_index) in ranges {
                if *call_start >= start && *call_end <= end {
                    var_to_call.push((text(left, source).to_owned(), *call_index));
                    break;
                }
            }
        }
    }
    if var_to_call.is_empty() {
        return;
    }
    walk_response_reads(body, source, &var_to_call, calls);
}

fn walk_response_reads(
    node: Node<'_>,
    source: &[u8],
    var_to_call: &[(String, usize)],
    calls: &mut [ClientCall],
) {
    if node.kind() == "call"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "attribute"
    {
        let obj = func
            .child_by_field_name("object")
            .or_else(|| named_children(func).into_iter().next());
        let attr = func
            .child_by_field_name("attribute")
            .or_else(|| named_children(func).into_iter().last());
        if let (Some(obj), Some(attr)) = (obj, attr)
            && obj.kind() == "identifier"
            && text(attr, source) == "get"
            && let Some((_, index)) = var_to_call.iter().find(|(var, _)| var == text(obj, source))
            && let Some(arg) = get_positional_args(node).into_iter().next()
            && let Some((field, dynamic)) = extract_string(arg, source)
            && !dynamic
            && !calls[*index].response_reads.contains(&field)
        {
            calls[*index].response_reads.push(field);
        }
    }
    if node.kind() == "subscript" {
        let obj = node
            .child_by_field_name("value")
            .or_else(|| named_children(node).into_iter().next());
        let subscript = node
            .child_by_field_name("subscript")
            .or_else(|| named_children(node).into_iter().nth(1));
        if let (Some(obj), Some(subscript)) = (obj, subscript)
            && obj.kind() == "identifier"
            && let Some((_, index)) = var_to_call.iter().find(|(var, _)| var == text(obj, source))
            && let Some((field, dynamic)) = extract_string(subscript, source)
            && !dynamic
            && !calls[*index].response_reads.contains(&field)
        {
            calls[*index].response_reads.push(field);
        }
    }
    for child in named_children(node) {
        walk_response_reads(child, source, var_to_call, calls);
    }
}

/// Parse all HTTP client calls from Python source.
#[must_use]
pub fn parse_clients(source: &str, file: &str) -> ParsedClients {
    let mut parsed = ParsedClients::default();
    if source.trim().is_empty() {
        return parsed;
    }
    let Some(tree) = parse_tree(source) else {
        return parsed;
    };
    let sanitised = tolerate_pep758(source);
    let bytes = sanitised.as_bytes();
    let root = tree.root_node();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "function_definition" | "async_function_definition"
        ) {
            parse_function(node, file, bytes, root, &mut parsed);
            continue; // Nested functions are not entered, matching the reference parser.
        }
        for child in named_children(node) {
            stack.push(child);
        }
    }
    parsed
}

/// First segment after `/api/`, used for target attribution.
#[must_use]
pub fn first_api_segment(path: &str) -> &str {
    crate::contracts::paths::first_api_segment(path)
}

/// Extract `@router.<method>("path")` statement lines from Python source (for route discovery).
#[must_use]
pub fn route_path_param_names(path: &str) -> Vec<String> {
    PATH_PARAM
        .captures_iter(path)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_owned()))
        .collect()
}

/// Expose the static-string extractor to the route parser.
pub(crate) fn static_string(node: Node<'_>, source: &[u8]) -> Option<String> {
    extract_static_string(node, source)
}

/// Expose the general string extractor to the route parser.
pub(crate) fn string_value(node: Node<'_>, source: &[u8]) -> Option<(String, bool)> {
    extract_string(node, source)
}

/// Expose the node-text helper to the route parser.
pub(crate) fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    text(node, source)
}

/// Expose the named-children helper to the route parser.
pub(crate) fn named(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
}

/// Expose the all-children helper to the route parser.
pub(crate) fn children(node: Node<'_>) -> Vec<Node<'_>> {
    all_children(node)
}

/// Expose the line helper to the route parser.
pub(crate) fn node_line(node: Node<'_>) -> u32 {
    line_of(node)
}
