//! `FastAPI` route and Pydantic model extraction via tree-sitter.
//!
//! Translates the reference `src/parsers/route_parser.py`, `schema_parser.py` and the
//! `include_router(prefix=...)` composition from `scan_coding.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::contracts::python_client::{
    children, named, node_line, node_text, static_string, string_value,
};
use crate::contracts::types::{
    ModelField, PydanticModel, QueryParam, RouteDefinition, ServiceSchema, has_extension,
};

const HTTP_METHODS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "trace",
];
const BUILTIN_TYPES: &[&str] = &[
    "str",
    "int",
    "float",
    "bool",
    "dict",
    "list",
    "tuple",
    "set",
    "bytes",
    "None",
    "Request",
    "Response",
    "BackgroundTasks",
    "HTTPException",
    "Depends",
];
const SIMPLE_TYPES: &[&str] = &["str", "int", "float", "bool"];

static API_ROUTER_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"api_router\s*=\s*APIRouter\([^)]*prefix\s*=\s*["']([^"']*)["']"#)
        .unwrap_or_else(|_| fallback_regex())
});
static INCLUDE_ROUTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:app|api_router)\.include_router\(\s*(\w+)\s*,\s*prefix\s*=\s*["']([^"']*)["']"#,
    )
    .unwrap_or_else(|_| fallback_regex())
});
static ROUTER_SPEC_TUPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\(\s*["']routers\.(\w+)["']\s*,\s*["']([^"']*)["']"#)
        .unwrap_or_else(|_| fallback_regex())
});

fn fallback_regex() -> Regex {
    Regex::new("$^").unwrap_or_else(|_| panic!("empty regex is valid"))
}

fn parse_tree(source: &str) -> Option<tree_sitter::Tree> {
    let sanitised = crate::contracts::python_client::tolerate_pep758(source);
    let mut parser = Parser::new();
    let language = tree_sitter::Language::new(tree_sitter_python::LANGUAGE);
    if parser.set_language(&language).is_err() {
        return None;
    }
    parser.parse(sanitised.as_bytes(), None)
}

fn line(node: Node<'_>) -> u32 {
    node_line(node)
}

fn text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    node_text(node, source)
}

fn find_first_call(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "call" {
        return Some(node);
    }
    for child in named(node) {
        if let Some(found) = find_first_call(child) {
            return Some(found);
        }
    }
    None
}

/// Compute the external router prefix a route file inherits from a service's `main.py` /
/// `app_factory.py` (`app.include_router(router, prefix=...)`), keyed by module stem.
fn include_prefix_map(main_text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let api_base = API_ROUTER_PREFIX
        .captures(main_text)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_owned()))
        .unwrap_or_default();
    for caps in INCLUDE_ROUTER.captures_iter(main_text) {
        let Some(router_var) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(raw_prefix) = caps.get(2).map(|m| m.as_str()) else {
            continue;
        };
        let whole = caps.get(0).map_or("", |m| m.as_str());
        let prefix = if whole.contains("api_router.include_router") {
            format!("{api_base}{raw_prefix}")
        } else {
            raw_prefix.to_owned()
        };
        let stem = router_module_stem(main_text, router_var);
        map.entry(stem).or_insert(prefix);
    }
    for caps in ROUTER_SPEC_TUPLE.captures_iter(main_text) {
        let Some(stem) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(prefix) = caps.get(2).map(|m| m.as_str()) else {
            continue;
        };
        map.entry(stem.to_owned())
            .or_insert_with(|| prefix.to_owned());
    }
    map
}

fn router_module_stem(main_text: &str, router_var: &str) -> String {
    let pattern = format!(
        r"from\s+[\w.]+\.(\w+)\s+import\s+router\s+as\s+{}",
        regex::escape(router_var)
    );
    if let Ok(re) = Regex::new(&pattern)
        && let Some(caps) = re.captures(main_text)
        && let Some(stem) = caps.get(1)
    {
        return stem.as_str().to_owned();
    }
    // Also accept `from ... import <router_var>` (already the module's name).
    router_var
        .strip_suffix("_router")
        .map_or_else(|| router_var.to_owned(), str::to_owned)
}

fn candidate_main_files(file_rel: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut dir = file_rel.rsplit_once('/').map(|(dir, _)| dir.to_owned());
    while let Some(current) = dir {
        let prefix = if current.is_empty() {
            String::new()
        } else {
            format!("{current}/")
        };
        for candidate in [
            format!("{prefix}src/main.py"),
            format!("{prefix}src/app_factory.py"),
            format!("{prefix}main.py"),
            format!("{prefix}app_factory.py"),
        ] {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        dir = if let Some((parent, _)) = current.rsplit_once('/') {
            Some(parent.to_owned())
        } else if current.is_empty() {
            None
        } else {
            Some(String::new())
        };
    }
    candidates
}

fn pick_main_file(candidates: &[String], texts: &BTreeMap<String, String>) -> Option<String> {
    let existing: Vec<&String> = candidates
        .iter()
        .filter(|candidate| texts.contains_key(*candidate))
        .collect();
    if existing.is_empty() {
        return None;
    }
    // Prefer src/main.py unless it delegates to app_factory with include_router there.
    let main = existing
        .iter()
        .find(|candidate| candidate.ends_with("src/main.py"))
        .or_else(|| {
            existing
                .iter()
                .find(|candidate| candidate.ends_with("main.py"))
        })
        .copied();
    let factory = existing
        .iter()
        .find(|candidate| candidate.ends_with("src/app_factory.py"))
        .or_else(|| {
            existing
                .iter()
                .find(|candidate| candidate.ends_with("app_factory.py"))
        })
        .copied();
    match (main, factory) {
        (Some(main), Some(factory)) => {
            let main_text = texts.get(main).map_or("", String::as_str);
            if main_text.contains("app_factory") {
                Some(factory.clone())
            } else if main_text.contains("include_router") {
                Some(main.clone())
            } else {
                Some(factory.clone())
            }
        }
        (Some(main), None) => Some(main.clone()),
        (None, Some(factory)) => Some(factory.clone()),
        (None, None) => None,
    }
}

/// Compute the external prefix for every Python file in the tree.
#[must_use]
pub fn external_prefixes(texts: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    for file in texts.keys() {
        if !has_extension(file, "py") {
            continue;
        }
        let stem = file
            .rsplit('/')
            .next()
            .unwrap_or(file)
            .strip_suffix(".py")
            .unwrap_or(file);
        let candidates = candidate_main_files(file);
        let prefix = pick_main_file(&candidates, texts)
            .and_then(|main| texts.get(&main).map(|text| include_prefix_map(text)))
            .and_then(|map| {
                map.get(stem).cloned().or_else(|| {
                    let modules_stem = format!("{stem}_modules");
                    map.get(&modules_stem).cloned()
                })
            })
            .unwrap_or_default();
        if !prefix.is_empty() {
            result.insert(file.clone(), prefix);
        }
    }
    result
}

/// Parse all `FastAPI` route definitions from one Python source file.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one linear FastAPI route extraction pass.
pub fn parse_routes(source: &str, file: &str, external_prefix: &str) -> Vec<RouteDefinition> {
    let mut routes = Vec::new();
    if source.trim().is_empty() {
        return routes;
    }
    let Some(tree) = parse_tree(source) else {
        return routes;
    };
    let sanitised = crate::contracts::python_client::tolerate_pep758(source);
    let bytes = sanitised.as_bytes();
    let root = tree.root_node();

    let router_prefixes = find_router_prefixes(root, bytes);
    let file_prefix = match router_prefixes.len() {
        1 => router_prefixes.values().next().cloned(),
        0 => Some(String::new()),
        _ => None,
    };

    let mut stmt_nodes: Vec<Node<'_>> = named(root);
    for node in named(root) {
        if !matches!(
            node.kind(),
            "function_definition" | "async_function_definition"
        ) {
            continue;
        }
        let Some(name) = node.child_by_field_name("name") else {
            continue;
        };
        if text(name, bytes) != "register" {
            continue;
        }
        let Some(params) = node.child_by_field_name("parameters") else {
            continue;
        };
        if !has_router_param(params, bytes) {
            continue;
        }
        if let Some(body) = node.child_by_field_name("body") {
            stmt_nodes.extend(named(body));
        }
    }

    for node in &stmt_nodes {
        if node.kind() != "decorated_definition" {
            continue;
        }
        let mut func_node = None;
        let mut decorators = Vec::new();
        for child in named(*node) {
            if child.kind() == "decorator" {
                decorators.push(child);
            } else if matches!(
                child.kind(),
                "function_definition" | "async_function_definition"
            ) {
                func_node = Some(child);
            }
        }
        let Some(func_node) = func_node else {
            continue;
        };
        let handler = func_node
            .child_by_field_name("name")
            .map(|name| text(name, bytes).to_owned());
        for decorator in decorators {
            let Some(call_node) = find_first_call(decorator) else {
                continue;
            };
            let Some(func) = call_node.child_by_field_name("function") else {
                continue;
            };
            if func.kind() != "attribute" {
                continue;
            }
            let idents: Vec<Node<'_>> = children(func)
                .into_iter()
                .filter(|child| child.kind() == "identifier")
                .collect();
            if idents.len() < 2 {
                continue;
            }
            let router_var = text(idents[0], bytes);
            let method_name = text(idents[idents.len() - 1], bytes);
            if !HTTP_METHODS.contains(&method_name) {
                continue;
            }
            let route_prefix = match &file_prefix {
                Some(prefix) => format!("{external_prefix}{prefix}"),
                None => format!(
                    "{external_prefix}{}",
                    router_prefixes.get(router_var).map_or("", String::as_str)
                ),
            };
            let Some(args) = call_node.child_by_field_name("arguments") else {
                continue;
            };
            let mut path = None;
            for arg in children(args) {
                if arg.kind() == "string"
                    && let Some(value) = static_string(arg, bytes)
                {
                    path = Some(value);
                    break;
                }
            }
            let Some(path) = path else {
                continue;
            };
            let full_path = format!("{route_prefix}{path}");
            let request_model = extract_request_model(func_node, bytes);
            let response_model = extract_response_model(decorator, bytes)
                .or_else(|| extract_return_annotation(func_node, bytes));
            let query_params = extract_query_params(func_node, &full_path, bytes);
            let status_code = extract_status_code(decorator, bytes);
            routes.push(RouteDefinition {
                method: method_name.to_uppercase(),
                path: full_path,
                request_model,
                response_model,
                query_params,
                status_code,
                file: file.to_owned(),
                line: line(decorator),
                handler: handler.clone(),
            });
        }
    }

    // Second pass: `<router>.add_api_route("path", handler, methods=[...])`.
    for node in &stmt_nodes {
        if node.kind() != "expression_statement" {
            continue;
        }
        for child in named(*node) {
            if child.kind() != "call" {
                continue;
            }
            let Some(func) = child.child_by_field_name("function") else {
                continue;
            };
            if func.kind() != "attribute" {
                continue;
            }
            let idents: Vec<Node<'_>> = children(func)
                .into_iter()
                .filter(|node| node.kind() == "identifier")
                .collect();
            if idents.len() < 2 {
                continue;
            }
            let router_var = text(idents[0], bytes);
            if text(idents[idents.len() - 1], bytes) != "add_api_route" {
                continue;
            }
            let route_prefix = match &file_prefix {
                Some(prefix) => format!("{external_prefix}{prefix}"),
                None => format!(
                    "{external_prefix}{}",
                    router_prefixes.get(router_var).map_or("", String::as_str)
                ),
            };
            let Some(args) = child.child_by_field_name("arguments") else {
                continue;
            };
            let mut path = None;
            let mut methods: Vec<String> = Vec::new();
            for arg in children(args) {
                if arg.kind() == "string" && path.is_none() {
                    path = static_string(arg, bytes);
                } else if arg.kind() == "keyword_argument" {
                    let key = arg
                        .child_by_field_name("name")
                        .or_else(|| named(arg).into_iter().next());
                    let value = arg
                        .child_by_field_name("value")
                        .or_else(|| named(arg).into_iter().nth(1));
                    if let (Some(key), Some(value)) = (key, value)
                        && text(key, bytes) == "methods"
                        && value.kind() == "list"
                    {
                        for item in named(value) {
                            if item.kind() == "string"
                                && let Some(method) = static_string(item, bytes)
                            {
                                methods.push(method.to_lowercase());
                            }
                        }
                    }
                }
            }
            let Some(path) = path else {
                continue;
            };
            let full_path = format!("{route_prefix}{path}");
            for method in methods {
                if !HTTP_METHODS.contains(&method.as_str()) {
                    continue;
                }
                routes.push(RouteDefinition {
                    method: method.to_uppercase(),
                    path: full_path.clone(),
                    request_model: None,
                    response_model: None,
                    query_params: Vec::new(),
                    status_code: 200,
                    file: file.to_owned(),
                    line: line(child),
                    handler: None,
                });
            }
        }
    }

    routes
}

fn has_router_param(params: Node<'_>, source: &[u8]) -> bool {
    for child in named(params) {
        match child.kind() {
            "identifier" if text(child, source) == "router" => return true,
            "typed_parameter" => {
                for sub in named(child) {
                    if sub.kind() == "identifier" && text(sub, source) == "router" {
                        return true;
                    }
                }
            }
            "default_parameter" | "typed_default_parameter" => {
                let name = child.child_by_field_name("name").or_else(|| {
                    named(child)
                        .into_iter()
                        .find(|sub| sub.kind() == "identifier")
                });
                if let Some(name) = name
                    && text(name, source) == "router"
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn find_router_prefixes(root: Node<'_>, source: &[u8]) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    for node in named(root) {
        if node.kind() != "expression_statement" {
            continue;
        }
        for child in named(node) {
            if child.kind() != "assignment" {
                continue;
            }
            let Some(lhs) = child.child_by_field_name("left") else {
                continue;
            };
            if lhs.kind() != "identifier" {
                continue;
            }
            let var_name = text(lhs, source).to_owned();
            for sub in named(child) {
                if sub.kind() != "call" {
                    continue;
                }
                let Some(func) = sub.child_by_field_name("function") else {
                    continue;
                };
                if text(func, source) != "APIRouter" {
                    continue;
                }
                let mut prefix = String::new();
                if let Some(args) = sub.child_by_field_name("arguments") {
                    for arg in children(args) {
                        if arg.kind() != "keyword_argument" {
                            continue;
                        }
                        let key = arg
                            .child_by_field_name("name")
                            .or_else(|| named(arg).into_iter().next());
                        let value = arg
                            .child_by_field_name("value")
                            .or_else(|| named(arg).into_iter().nth(1));
                        if let (Some(key), Some(value)) = (key, value)
                            && text(key, source) == "prefix"
                            && let Some(prefix_value) = static_string(value, source)
                        {
                            prefix = prefix_value;
                        }
                    }
                }
                result.insert(var_name.clone(), prefix);
            }
        }
    }
    result
}

fn extract_request_model(func_node: Node<'_>, source: &[u8]) -> Option<String> {
    let params = func_node.child_by_field_name("parameters")?;
    for child in named(params) {
        if !matches!(child.kind(), "typed_parameter" | "typed_default_parameter") {
            continue;
        }
        let mut type_node = None;
        for sub in named(child) {
            if sub.kind() == "type" {
                type_node = Some(sub);
                break;
            }
        }
        let Some(type_node) = type_node else {
            continue;
        };
        let type_text = text(type_node, source).trim();
        if BUILTIN_TYPES.contains(&type_text) {
            continue;
        }
        // A defaulted parameter is a request body only when the default is Body(...).
        if child.kind() == "typed_default_parameter" {
            let is_body = children(child).iter().any(|sub| {
                sub.kind() == "call"
                    && sub
                        .child_by_field_name("function")
                        .is_some_and(|func| text(func, source) == "Body")
            });
            if !is_body {
                continue;
            }
        }
        return Some(type_text.to_owned());
    }
    None
}

fn keyword_argument_value<'a>(call_node: Node<'a>, name: &str, source: &[u8]) -> Option<Node<'a>> {
    let args = call_node.child_by_field_name("arguments")?;
    for arg in children(args) {
        if arg.kind() != "keyword_argument" {
            continue;
        }
        let key = arg
            .child_by_field_name("name")
            .or_else(|| named(arg).into_iter().next())?;
        if text(key, source) != name {
            continue;
        }
        return arg
            .child_by_field_name("value")
            .or_else(|| named(arg).into_iter().nth(1));
    }
    None
}

fn extract_response_model(decorator: Node<'_>, source: &[u8]) -> Option<String> {
    for child in named(decorator) {
        if child.kind() != "call" {
            continue;
        }
        if let Some(value) = keyword_argument_value(child, "response_model", source) {
            return Some(text(value, source).trim().to_owned());
        }
    }
    None
}

fn extract_return_annotation(func_node: Node<'_>, source: &[u8]) -> Option<String> {
    let return_type = func_node.child_by_field_name("return_type")?;
    let type_text = text(return_type, source).trim();
    if BUILTIN_TYPES.contains(&type_text) || type_text.is_empty() {
        return None;
    }
    Some(type_text.to_owned())
}

fn extract_query_params(func_node: Node<'_>, path: &str, source: &[u8]) -> Vec<QueryParam> {
    let mut result = Vec::new();
    let Some(params) = func_node.child_by_field_name("parameters") else {
        return result;
    };
    let path_params: BTreeSet<String> =
        crate::contracts::python_client::route_path_param_names(path)
            .into_iter()
            .collect();
    for child in named(params) {
        match child.kind() {
            "typed_default_parameter" => {
                let mut name_node = None;
                let mut type_node = None;
                let mut default_node = None;
                for sub in named(child) {
                    match sub.kind() {
                        "identifier" if name_node.is_none() => name_node = Some(sub),
                        "type" => type_node = Some(sub),
                        "call" => default_node = Some(sub),
                        _ => {
                            if default_node.is_none() && sub.kind() != "identifier" {
                                default_node = Some(sub);
                            }
                        }
                    }
                }
                let Some(name_node) = name_node else {
                    continue;
                };
                let param_name = text(name_node, source);
                if matches!(param_name, "self" | "request" | "body")
                    || path_params.contains(param_name)
                {
                    continue;
                }
                let Some(default_node) = default_node else {
                    continue;
                };
                if default_node.kind() != "call" {
                    continue;
                }
                let Some(func) = default_node.child_by_field_name("function") else {
                    continue;
                };
                if text(func, source) != "Query" {
                    continue;
                }
                let required = query_required(default_node, source);
                let type_ann = type_node.map_or_else(
                    || "str".to_owned(),
                    |node| text(node, source).trim().to_owned(),
                );
                result.push(QueryParam {
                    name: param_name.to_owned(),
                    required,
                    type_annotation: type_ann,
                });
            }
            "typed_parameter" => {
                let mut name_node = None;
                let mut type_node = None;
                for sub in named(child) {
                    if sub.kind() == "identifier" && name_node.is_none() {
                        name_node = Some(sub);
                    } else if sub.kind() == "type" {
                        type_node = Some(sub);
                    }
                }
                let (Some(name_node), Some(type_node)) = (name_node, type_node) else {
                    continue;
                };
                let param_name = text(name_node, source);
                let type_text = text(type_node, source).trim();
                if matches!(param_name, "self" | "request" | "body")
                    || path_params.contains(param_name)
                {
                    continue;
                }
                if SIMPLE_TYPES.contains(&type_text) {
                    result.push(QueryParam {
                        name: param_name.to_owned(),
                        required: true,
                        type_annotation: type_text.to_owned(),
                    });
                }
            }
            _ => {}
        }
    }
    result
}

fn query_required(call_node: Node<'_>, source: &[u8]) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return true;
    };
    let mut required = true;
    for arg in children(args) {
        match arg.kind() {
            "ellipsis" => {
                required = true;
                break;
            }
            "keyword_argument" => {
                let key = arg
                    .child_by_field_name("name")
                    .or_else(|| named(arg).into_iter().next());
                if key.is_some_and(|key| matches!(text(key, source), "default" | "default_factory"))
                {
                    required = false;
                    break;
                }
            }
            "(" | ")" | "," | "comment" | "keyword_pattern" => {}
            _ => {
                required = false;
                break;
            }
        }
    }
    // `Query()` with no positional argument and no default keyword is required; `Query(...)`
    // handled above; `Query(pattern=...)` has only keyword args and stays required.
    required
}

fn extract_status_code(decorator: Node<'_>, source: &[u8]) -> u16 {
    for child in named(decorator) {
        if child.kind() != "call" {
            continue;
        }
        if let Some(value) = keyword_argument_value(child, "status_code", source) {
            return text(value, source).trim().parse::<u16>().unwrap_or(200);
        }
    }
    200
}

// ---------------------------------------------------------------------------
// Pydantic models
// ---------------------------------------------------------------------------

fn generic_type_parts<'a>(type_node: Node<'a>, source: &[u8]) -> Option<(String, Node<'a>)> {
    for child in named(type_node) {
        if child.kind() != "generic_type" {
            continue;
        }
        let mut ident = None;
        let mut type_param = None;
        for sub in named(child) {
            if sub.kind() == "identifier" && ident.is_none() {
                ident = Some(sub);
            } else if sub.kind() == "type_parameter" {
                type_param = Some(sub);
            }
        }
        if let (Some(ident), Some(type_param)) = (ident, type_param) {
            return Some((text(ident, source).to_owned(), type_param));
        }
    }
    None
}

fn type_parameter_types(type_param: Node<'_>) -> Vec<Node<'_>> {
    named(type_param)
        .into_iter()
        .filter(|child| child.kind() == "type")
        .collect()
}

fn extract_type_annotation(type_node: Node<'_>, source: &[u8]) -> String {
    if let Some((ident, type_param)) = generic_type_parts(type_node, source)
        && ident == "Optional"
        && let Some(inner) = type_parameter_types(type_param).into_iter().next()
    {
        let inner = extract_type_annotation(inner, source);
        return format!("{inner} | None");
    }
    text(type_node, source).trim().to_owned()
}

fn field_call_args(call_node: Node<'_>) -> Option<Node<'_>> {
    call_node.child_by_field_name("arguments").or_else(|| {
        named(call_node)
            .into_iter()
            .find(|child| child.kind() == "argument_list")
    })
}

fn field_call_required(call_node: Node<'_>, source: &[u8]) -> (bool, Option<String>) {
    let Some(args) = field_call_args(call_node) else {
        return (true, None);
    };
    let value_text = text(call_node, source).trim().to_owned();
    let mut positional_seen = false;
    for arg in children(args) {
        match arg.kind() {
            "(" | ")" | "," | "comment" => {}
            "ellipsis" => return (true, None),
            "keyword_argument" => {
                let key = arg
                    .child_by_field_name("name")
                    .or_else(|| named(arg).into_iter().next());
                if key.is_some_and(|key| matches!(text(key, source), "default" | "default_factory"))
                {
                    return (false, Some(value_text));
                }
            }
            _ => positional_seen = true,
        }
    }
    if positional_seen {
        (false, Some(value_text))
    } else {
        (true, None)
    }
}

fn is_field_call(call_node: Node<'_>, source: &[u8]) -> bool {
    call_node.kind() == "call"
        && call_node
            .child_by_field_name("function")
            .is_some_and(|func| text(func, source) == "Field")
}

fn check_annotated_field(type_node: Node<'_>, source: &[u8]) -> Option<(bool, Option<String>)> {
    let (ident, type_param) = generic_type_parts(type_node, source)?;
    if ident != "Annotated" {
        return None;
    }
    for child in named(type_param) {
        let call_node = if is_field_call(child, source) {
            Some(child)
        } else if child.kind() == "type" {
            named(child)
                .into_iter()
                .find(|sub| is_field_call(*sub, source))
        } else {
            None
        };
        if let Some(call_node) = call_node {
            return Some(field_call_required(call_node, source));
        }
    }
    None
}

fn extract_annotated_inner_type(type_node: Node<'_>, source: &[u8]) -> String {
    if let Some((ident, type_param)) = generic_type_parts(type_node, source)
        && ident == "Annotated"
        && let Some(inner) = type_parameter_types(type_param).into_iter().next()
    {
        return extract_type_annotation(inner, source);
    }
    text(type_node, source).trim().to_owned()
}

fn assignment_required(assignment: Node<'_>, source: &[u8]) -> (bool, Option<String>) {
    let direct = children(assignment);
    let eq_index = direct.iter().position(|child| child.kind() == "=");
    let Some(eq_index) = eq_index else {
        return (true, None);
    };
    let value_node = direct
        .iter()
        .skip(eq_index + 1)
        .find(|child| child.kind() != "comment");
    let Some(value_node) = value_node else {
        return (true, None);
    };
    let value_text = text(*value_node, source).trim().to_owned();
    if value_node.kind() == "call"
        && value_node
            .child_by_field_name("function")
            .is_some_and(|func| text(func, source) == "Field")
    {
        return field_call_required(*value_node, source);
    }
    (false, Some(value_text))
}

fn class_body_node(class_node: Node<'_>) -> Option<Node<'_>> {
    class_node.child_by_field_name("body").or_else(|| {
        named(class_node)
            .into_iter()
            .find(|child| child.kind() == "block")
    })
}

fn class_bases(class_node: Node<'_>, source: &[u8]) -> Vec<String> {
    let Some(superclasses) = class_node.child_by_field_name("superclasses").or_else(|| {
        named(class_node)
            .into_iter()
            .find(|child| child.kind() == "argument_list")
    }) else {
        return Vec::new();
    };
    let mut bases = Vec::new();
    for child in named(superclasses) {
        if matches!(child.kind(), "identifier" | "attribute") {
            bases.push(text(child, source).to_owned());
        }
    }
    bases
}

fn class_assignments(body: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    for stmt in named(body) {
        if stmt.kind() == "expression_statement" {
            for child in named(stmt) {
                if child.kind() == "assignment" {
                    out.push(child);
                }
            }
        } else if stmt.kind() == "assignment" {
            out.push(stmt);
        }
    }
    out
}

fn extract_fields(body: Node<'_>, source: &[u8]) -> Vec<ModelField> {
    let mut fields = Vec::new();
    for assignment in class_assignments(body) {
        let mut name_node = None;
        let mut type_node = None;
        for sub in named(assignment) {
            if sub.kind() == "identifier" && name_node.is_none() {
                name_node = Some(sub);
            } else if sub.kind() == "type" && type_node.is_none() {
                type_node = Some(sub);
            }
        }
        let (Some(name_node), Some(type_node)) = (name_node, type_node) else {
            continue;
        };
        let name = text(name_node, source).to_owned();
        let (required, default, type_ann) = if let Some((annotated_required, annotated_default)) =
            check_annotated_field(type_node, source)
        {
            let (mut required, mut default) = (annotated_required, annotated_default);
            if required {
                let (rhs_required, rhs_default) = assignment_required(assignment, source);
                if !rhs_required {
                    required = false;
                    default = rhs_default;
                }
            }
            (
                required,
                default,
                extract_annotated_inner_type(type_node, source),
            )
        } else {
            let (required, default) = assignment_required(assignment, source);
            (
                required,
                default,
                extract_type_annotation(type_node, source),
            )
        };
        fields.push(ModelField {
            name,
            type_annotation: type_ann,
            required,
            default,
        });
    }
    fields
}

fn has_model_validator(body: Node<'_>, source: &[u8]) -> bool {
    for stmt in named(body) {
        if stmt.kind() != "decorated_definition" {
            continue;
        }
        for child in named(stmt) {
            if child.kind() == "decorator" && text(child, source).contains("model_validator") {
                return true;
            }
        }
    }
    false
}

fn extract_enum_members(body: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut values = Vec::new();
    for assignment in class_assignments(body) {
        let direct = children(assignment);
        let Some(eq_index) = direct.iter().position(|child| child.kind() == "=") else {
            continue;
        };
        let value_node = direct
            .iter()
            .skip(eq_index + 1)
            .find(|child| child.kind() != "comment");
        if let Some(value_node) = value_node {
            match value_node.kind() {
                "string" => {
                    if let Some((value, dynamic)) = string_value(*value_node, source)
                        && !dynamic
                    {
                        values.push(value);
                    }
                }
                "integer" => values.push(text(*value_node, source).to_owned()),
                _ => {}
            }
        }
    }
    values
}

/// Parse Pydantic models and enum classes from one Python source file (unresolved inheritance).
#[must_use]
pub fn parse_schemas(source: &str, file: &str) -> ServiceSchema {
    let mut schema = ServiceSchema::default();
    if source.trim().is_empty() {
        return schema;
    }
    let Some(tree) = parse_tree(source) else {
        return schema;
    };
    let sanitised = crate::contracts::python_client::tolerate_pep758(source);
    let bytes = sanitised.as_bytes();
    let root = tree.root_node();

    let mut classes: Vec<(Node<'_>, String, Vec<String>)> = Vec::new();
    for node in named(root) {
        if node.kind() != "class_definition" {
            continue;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            continue;
        };
        let name = text(name_node, bytes).to_owned();
        let bases = class_bases(node, bytes);
        classes.push((node, name, bases));
    }

    let mut model_names: BTreeSet<String> = BTreeSet::new();
    loop {
        let mut changed = false;
        for (_, name, bases) in &classes {
            if model_names.contains(name) {
                continue;
            }
            if bases.iter().any(|base| base == "BaseModel")
                || bases.iter().any(|base| model_names.contains(base))
            {
                model_names.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (node, name, bases) in &classes {
        if !model_names.contains(name) {
            continue;
        }
        let Some(body) = class_body_node(*node) else {
            continue;
        };
        let fields = extract_fields(body, bytes);
        let has_validator = has_model_validator(body, bytes);
        schema.models.insert(
            name.clone(),
            PydanticModel {
                name: name.clone(),
                bases: bases.clone(),
                fields,
                has_model_validator: has_validator,
                enum_values: Vec::new(),
                file: file.to_owned(),
                line: line(*node),
            },
        );
    }

    for (node, name, bases) in &classes {
        if model_names.contains(name) {
            continue;
        }
        if !bases
            .iter()
            .any(|base| matches!(base.as_str(), "StrEnum" | "IntEnum" | "Enum"))
        {
            continue;
        }
        let Some(body) = class_body_node(*node) else {
            continue;
        };
        let enum_values = extract_enum_members(body, bytes);
        if !enum_values.is_empty() {
            schema.models.insert(
                name.clone(),
                PydanticModel {
                    name: name.clone(),
                    bases: bases.clone(),
                    fields: Vec::new(),
                    has_model_validator: false,
                    enum_values,
                    file: file.to_owned(),
                    line: line(*node),
                },
            );
        }
    }
    schema
}

/// Merge parent model fields into child models across the merged schema.
pub fn resolve_inheritance(schema: &mut ServiceSchema) {
    let names: Vec<String> = schema.models.keys().cloned().collect();
    let mut resolved: BTreeSet<String> = BTreeSet::new();
    for name in names {
        let mut stack = BTreeSet::new();
        resolve_model(schema, &name, &mut resolved, &mut stack);
    }
}

fn resolve_model(
    schema: &mut ServiceSchema,
    name: &str,
    resolved: &mut BTreeSet<String>,
    stack: &mut BTreeSet<String>,
) -> Vec<ModelField> {
    let Some(model) = schema.models.get(name).cloned() else {
        return Vec::new();
    };
    if resolved.contains(name) {
        return model.fields;
    }
    if !stack.insert(name.to_owned()) {
        return model.fields;
    }
    let own_names: BTreeSet<String> = model.fields.iter().map(|f| f.name.clone()).collect();
    let mut parent_fields: Vec<ModelField> = Vec::new();
    let mut seen: BTreeSet<String> = own_names;
    for base in &model.bases {
        if base == "BaseModel" {
            continue;
        }
        if schema.models.contains_key(base) {
            for field in resolve_model(schema, base, resolved, stack) {
                if seen.insert(field.name.clone()) {
                    parent_fields.push(field);
                }
            }
        }
    }
    let mut fields = parent_fields;
    fields.extend(model.fields.clone());
    let mut updated = model;
    updated.fields.clone_from(&fields);
    schema.models.insert(name.to_owned(), updated);
    resolved.insert(name.to_owned());
    stack.remove(name);
    fields
}
