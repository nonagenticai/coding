//! TypeScript / JavaScript / Svelte client call extraction and GraphQL document discovery.
//!
//! Translates the reference `src/parsers/ts_client_parser.py` (plus `createServiceClient`
//! support from `scan_frontend_consumers.py`) and `src/parsers/gql_document_parser.py`.
//! Calls are extracted from a tree-sitter AST; a parse error is surfaced separately and never
//! treated as a clean parse. Unresolved dynamic paths/prefixes become opaque WARN records.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::contracts::python_client::OpaqueCall;
use crate::contracts::types::{ClientCall, GqlDocument, has_extension};

/// Parsed TS/JS/Svelte client calls.
#[derive(Debug, Clone, Default)]
pub struct ParsedTsClients {
    /// Extracted calls.
    pub calls: Vec<ClientCall>,
    /// Opaque/dynamic calls (WARN, never FAIL).
    pub opaque: Vec<OpaqueCall>,
}

const KNOWN_CALLERS: &[&str] = &["fetch", "apiClient", "fetchWithAuth"];
const URL_WRAPPERS: &[&str] = &["encodeURIComponent", "encodeURI", "String"];
const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const CLIENT_VERBS: &[&str] = &["get", "post", "put", "patch", "delete"];

static SVELTE_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<script\b[^>]*>(.*?)</script>").unwrap_or_else(|_| fallback_regex())
});
static SERVICE_CLIENT_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\bconst|\blet|\bvar)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*createServiceClient\s*\(\s*(?:'([^']*)'|"([^"]*)"|`([^`]*)`)\s*\)"#,
    )
    .unwrap_or_else(|_| fallback_regex())
});
static TEMPLATE_CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)(?:\bconst|\blet|\bvar)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:(?:gql|graphql)\s*)?`((?:\\.|[^`])*)`",
    )
    .unwrap_or_else(|_| fallback_regex())
});
static GQL_DOCUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)(?:\bexport\s+)?(?:\bconst|\blet|\bvar)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:gql|graphql)\s*`((?:\\.|[^`])*)`",
    )
    .unwrap_or_else(|_| fallback_regex())
});
static INTERPOLATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").unwrap_or_else(|_| fallback_regex())
});

fn fallback_regex() -> Regex {
    Regex::new("$^").unwrap_or_else(|_| panic!("empty regex is valid"))
}

fn language_for(path: &str) -> tree_sitter::Language {
    if has_extension(path, "tsx") || has_extension(path, "jsx") {
        tree_sitter::Language::new(tree_sitter_typescript::LANGUAGE_TSX)
    } else if has_extension(path, "js") || has_extension(path, "mjs") || has_extension(path, "cjs")
    {
        tree_sitter::Language::new(tree_sitter_javascript::LANGUAGE)
    } else {
        tree_sitter::Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT)
    }
}

fn parse_tree(source: &str, path: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    if parser.set_language(&language_for(path)).is_err() {
        return None;
    }
    parser.parse(source.as_bytes(), None)
}

/// Report a syntax error in a TS/JS/Svelte file, returning `(line, message)`.
#[must_use]
pub fn syntax_error(source: &str, path: &str) -> Option<(u32, String)> {
    let is_svelte = path.ends_with(".svelte");
    let body = if is_svelte {
        SVELTE_SCRIPT
            .captures(source)
            .and_then(|caps| caps.get(1))
            .map_or_else(String::new, |m| m.as_str().to_owned())
    } else {
        source.to_owned()
    };
    if body.trim().is_empty() {
        return None;
    }
    let parse_path = if is_svelte { "script.ts" } else { path };
    let tree = parse_tree(&body, parse_path)?;
    let root = tree.root_node();
    if !root.has_error() {
        return None;
    }
    let mut node = root;
    loop {
        let mut next = None;
        for index in 0..node.child_count() {
            if let Some(child) = node.child(index)
                && (child.is_error() || child.is_missing() || child.has_error())
            {
                next = Some(child);
                break;
            }
        }
        match next {
            Some(child) if child.kind() == "ERROR" || child.is_error() || child.is_missing() => {
                let line = u32::try_from(child.start_position().row + 1).unwrap_or(u32::MAX);
                let raw = text(child, body.as_bytes());
                let snippet: String = raw.chars().take(120).collect();
                let message = if snippet.trim().is_empty() {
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

fn strip_quotes(raw: &str) -> &str {
    if raw.len() >= 2 {
        let bytes = raw.as_bytes();
        if (bytes[0] == b'\'' || bytes[0] == b'"' || bytes[0] == b'`')
            && bytes[raw.len() - 1] == bytes[0]
        {
            return &raw[1..raw.len() - 1];
        }
    }
    raw
}

fn inner_identifier(substitution: Node<'_>, source: &[u8]) -> Option<String> {
    let mut stack = named_children(substitution);
    let mut first_identifier = None;
    let mut cursor = 0usize;
    while cursor < stack.len() {
        let node = stack[cursor];
        cursor += 1;
        if node.kind() == "identifier" {
            let name = text(node, source);
            if !URL_WRAPPERS.contains(&name) {
                return Some(name.to_owned());
            }
            if first_identifier.is_none() {
                first_identifier = Some(name.to_owned());
            }
        }
        for child in named_children(node) {
            stack.push(child);
        }
    }
    first_identifier
}

/// Extract a URL string or template literal with `${expr}` placeholders collapsed to `{ident}`.
fn extract_url(node: Node<'_>, source: &[u8]) -> Option<(String, bool)> {
    match node.kind() {
        "string" => {
            let value = strip_quotes(text(node, source));
            Some((value.to_owned(), false))
        }
        "template_string" => {
            let mut out = String::new();
            let mut dynamic = false;
            for child in all_children(node) {
                match child.kind() {
                    "`" => {}
                    "template_substitution" => {
                        dynamic = true;
                        let ident =
                            inner_identifier(child, source).unwrap_or_else(|| "arg".to_owned());
                        out.push('{');
                        out.push_str(&ident);
                        out.push('}');
                    }
                    _ => out.push_str(text(child, source)),
                }
            }
            Some((out, dynamic))
        }
        _ => None,
    }
}

fn collect_url_variables(root: Node<'_>, source: &[u8]) -> BTreeMap<String, (String, bool)> {
    let mut found: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "variable_declarator" => {
                let name = node.child_by_field_name("name");
                let value = node.child_by_field_name("value");
                record_url_variable(name, value, source, &mut found, false);
            }
            "assignment_expression" => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                record_url_variable(left, right, source, &mut found, true);
            }
            _ => {}
        }
        for child in named_children(node) {
            stack.push(child);
        }
    }
    found
        .into_iter()
        .filter_map(|(name, values)| {
            let mut unique: Vec<(String, bool)> = Vec::new();
            for value in values {
                if !unique.iter().any(|(url, _)| url == &value.0) {
                    unique.push(value);
                }
            }
            if unique.len() == 1 {
                unique.pop().map(|value| (name, value))
            } else {
                None
            }
        })
        .collect()
}

fn record_url_variable(
    name_node: Option<Node<'_>>,
    value_node: Option<Node<'_>>,
    source: &[u8],
    found: &mut BTreeMap<String, Vec<(String, bool)>>,
    require_identifier: bool,
) {
    let (Some(name_node), Some(value_node)) = (name_node, value_node) else {
        return;
    };
    if require_identifier && name_node.kind() != "identifier" {
        return;
    }
    if name_node.kind() != "identifier" {
        return;
    }
    if let Some(url) = extract_url(value_node, source)
        && (url.0.starts_with("/api/") || url.0.contains("/api/"))
    {
        found
            .entry(text(name_node, source).to_owned())
            .or_default()
            .push(url);
    }
}

fn positional_args(call_node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    named_children(args)
        .into_iter()
        .filter(|child| child.kind() != "comment")
        .collect()
}

fn pair_key_text(pair: Node<'_>, source: &[u8]) -> Option<String> {
    let key = pair.child_by_field_name("key")?;
    match key.kind() {
        "string" => Some(strip_quotes(text(key, source)).to_owned()),
        _ => Some(text(key, source).to_owned()),
    }
}

fn options_pairs(options: Node<'_>) -> Vec<Node<'_>> {
    named_children(options)
        .into_iter()
        .filter(|child| child.kind() == "pair")
        .collect()
}

fn extract_method(options: Node<'_>, source: &[u8]) -> Option<String> {
    for pair in options_pairs(options) {
        if pair_key_text(pair, source).as_deref() != Some("method") {
            continue;
        }
        let value = pair.child_by_field_name("value")?;
        if value.kind() == "string" {
            return Some(strip_quotes(text(value, source)).to_owned());
        }
    }
    None
}

fn object_top_level_keys(obj: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut keys = Vec::new();
    for child in named_children(obj) {
        if child.kind() == "pair" {
            if let Some(key) = pair_key_text(child, source)
                && !key.is_empty()
                && !keys.contains(&key)
            {
                keys.push(key);
            }
        } else if child.kind() == "shorthand_property_identifier" {
            let key = text(child, source).to_owned();
            if !key.is_empty() && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys
}

fn extract_body(options: Node<'_>, source: &[u8], caller: &str) -> (Vec<String>, bool) {
    for pair in options_pairs(options) {
        if pair_key_text(pair, source).as_deref() != Some("body") {
            continue;
        }
        let Some(value) = pair.child_by_field_name("value") else {
            return (Vec::new(), true);
        };
        if caller == "apiClient" || caller.starts_with("service:") {
            if value.kind() == "object" {
                return (object_top_level_keys(value, source), false);
            }
            return (Vec::new(), true);
        }
        if value.kind() == "call_expression" {
            let Some(func) = value.child_by_field_name("function") else {
                return (Vec::new(), true);
            };
            if text(func, source) == "JSON.stringify" {
                let Some(args) = value.child_by_field_name("arguments") else {
                    return (Vec::new(), true);
                };
                let pos: Vec<Node<'_>> = named_children(args)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect();
                if let Some(first) = pos.first()
                    && first.kind() == "object"
                {
                    return (object_top_level_keys(*first, source), false);
                }
            }
            return (Vec::new(), true);
        }
        return (Vec::new(), true);
    }
    (Vec::new(), false)
}

fn split_query(url: &str) -> (String, Vec<String>) {
    let Some((path, query)) = url.split_once('?') else {
        return (url.to_owned(), Vec::new());
    };
    let mut names = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let name = part.split_once('=').map_or(part, |(name, _)| name);
        if !name.is_empty() && !names.iter().any(|existing| existing == name) {
            names.push(name.to_owned());
        }
    }
    (path.to_owned(), names)
}

fn snippet(node: Node<'_>, source: &[u8]) -> String {
    let raw = text(node, source);
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(200).collect()
}

fn service_client_prefixes(source: &str) -> BTreeMap<String, String> {
    let mut prefixes = BTreeMap::new();
    for caps in SERVICE_CLIENT_DECL.captures_iter(source) {
        let Some(name) = caps.get(1) else {
            continue;
        };
        let value = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .map_or("", |m| m.as_str());
        if !value.is_empty() {
            prefixes.insert(name.as_str().to_owned(), value.to_owned());
        }
    }
    prefixes
}

/// Parse all client calls from one TS/JS/Svelte source.
#[must_use]
pub fn parse_clients(source: &str, file: &str) -> ParsedTsClients {
    let mut parsed = ParsedTsClients::default();
    let is_svelte = file.ends_with(".svelte");
    let body = if is_svelte {
        SVELTE_SCRIPT
            .captures(source)
            .and_then(|caps| caps.get(1))
            .map_or_else(String::new, |m| m.as_str().to_owned())
    } else {
        source.to_owned()
    };
    if body.trim().is_empty() {
        return parsed;
    }
    let parse_path = if is_svelte { "component.ts" } else { file };
    let Some(tree) = parse_tree(&body, parse_path) else {
        return parsed;
    };
    let bytes = body.as_bytes();
    let root = tree.root_node();
    let url_vars = collect_url_variables(root, bytes);
    let service_prefixes = service_client_prefixes(&body);

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression" {
            extract_call(node, file, bytes, &url_vars, &service_prefixes, &mut parsed);
        }
        for child in named_children(node) {
            stack.push(child);
        }
    }
    parsed
}

/// Accumulates state for one call extraction.
struct ExtractCtx<'a> {
    file: &'a str,
    source: &'a [u8],
    url_vars: &'a BTreeMap<String, (String, bool)>,
}

fn extract_call(
    call_node: Node<'_>,
    file: &str,
    source: &[u8],
    url_vars: &BTreeMap<String, (String, bool)>,
    service_prefixes: &BTreeMap<String, String>,
    parsed: &mut ParsedTsClients,
) {
    let ctx = ExtractCtx {
        file,
        source,
        url_vars,
    };
    let Some(func) = call_node.child_by_field_name("function") else {
        return;
    };
    match func.kind() {
        "identifier" => {
            let caller = text(func, source);
            if !KNOWN_CALLERS.contains(&caller) {
                return;
            }
            extract_known_caller(call_node, caller, &ctx, parsed);
        }
        "member_expression" => {
            let Some(object) = func.child_by_field_name("object") else {
                return;
            };
            let Some(property) = func.child_by_field_name("property") else {
                return;
            };
            if object.kind() != "identifier" {
                return;
            }
            let obj_name = text(object, source);
            let Some(prefix) = service_prefixes.get(obj_name) else {
                return;
            };
            let verb = text(property, source);
            if !CLIENT_VERBS.contains(&verb) {
                return;
            }
            extract_service_client_call(call_node, prefix, verb, &ctx, parsed);
        }
        _ => {}
    }
}

fn extract_known_caller(
    call_node: Node<'_>,
    caller: &str,
    ctx: &ExtractCtx<'_>,
    parsed: &mut ParsedTsClients,
) {
    let positional = positional_args(call_node);
    let Some(first) = positional.first().copied() else {
        return;
    };
    let mut extracted = extract_url(first, ctx.source);
    if extracted.is_none() && first.kind() == "identifier" {
        extracted = ctx.url_vars.get(text(first, ctx.source)).cloned();
    }
    let Some((raw_url, mut dynamic)) = extracted else {
        if first.kind() == "identifier"
            || first.kind() == "call_expression"
            || first.kind() == "binary_expression"
        {
            parsed.opaque.push(OpaqueCall {
                file: ctx.file.to_owned(),
                line: line_of(call_node),
                caller: caller.to_owned(),
                kind: "path_unresolved".to_owned(),
                message: format!(
                    "{}: {caller}(...) path argument `{}` cannot be resolved statically",
                    ctx.file,
                    text(first, ctx.source)
                ),
                method: None,
                path: None,
            });
        }
        return;
    };
    let mut base_url_source = "absent";
    let mut raw_url = raw_url;
    if !raw_url.starts_with("/api/") {
        if let Some(index) = raw_url.find("/api/") {
            raw_url = raw_url[index..].to_owned();
            base_url_source = "unresolved";
            dynamic = true;
        } else {
            return; // Not an API path (external URL, static asset, ...).
        }
    }
    let (path, query_params) = split_query(&raw_url);
    let mut method = "GET".to_owned();
    let mut payload_fields = Vec::new();
    let mut payload_opaque = false;
    if let Some(options) = positional.get(1)
        && options.kind() == "object"
    {
        if let Some(found) = extract_method(*options, ctx.source) {
            method = found;
        }
        let (fields, opaque) = extract_body(*options, ctx.source, caller);
        payload_fields = fields;
        payload_opaque = opaque;
    }
    let method = method.to_uppercase();
    if !HTTP_METHODS.contains(&method.as_str()) {
        return;
    }
    let mut query_params_opaque = false;
    if let Some(options) = positional.get(1)
        && options.kind() == "object"
    {
        for pair in options_pairs(*options) {
            if pair_key_text(pair, ctx.source).as_deref() == Some("params") {
                let value = pair.child_by_field_name("value");
                match value.map(|v| v.kind()) {
                    Some("object" | "null") | None => {}
                    _ => query_params_opaque = true,
                }
            }
        }
    }
    let mut call = ClientCall::literal();
    call.method = method;
    call.path = path;
    call.payload_fields = payload_fields;
    call.payload_opaque = payload_opaque;
    call.query_params = query_params;
    call.query_params_opaque = query_params_opaque;
    caller.clone_into(&mut call.caller);
    ctx.file.clone_into(&mut call.file);
    call.line = line_of(call_node);
    base_url_source.clone_into(&mut call.base_url_source);
    call.dynamic = dynamic;
    call.snippet = snippet(call_node, ctx.source);
    parsed.calls.push(call);
}

fn extract_service_client_call(
    call_node: Node<'_>,
    prefix: &str,
    verb: &str,
    ctx: &ExtractCtx<'_>,
    parsed: &mut ParsedTsClients,
) {
    let positional = positional_args(call_node);
    let Some(first) = positional.first().copied() else {
        return;
    };
    let Some((raw_sub, dynamic)) = extract_url(first, ctx.source) else {
        parsed.opaque.push(OpaqueCall {
            file: ctx.file.to_owned(),
            line: line_of(call_node),
            caller: format!("service:{prefix}"),
            kind: "path_unresolved".to_owned(),
            message: format!(
                "{}: service client `.{verb}(...)` path argument `{}` cannot be resolved statically",
                ctx.file,
                text(first, ctx.source)
            ),
            method: Some(verb.to_uppercase()),
            path: None,
        });
        return;
    };
    let full_path = if raw_sub.is_empty() {
        prefix.to_owned()
    } else {
        format!(
            "{}/{}",
            prefix.trim_end_matches('/'),
            raw_sub.trim_start_matches('/')
        )
    };
    let (path, query_params) = split_query(&full_path);
    let mut payload_fields = Vec::new();
    let mut payload_opaque = false;
    if let Some(options) = positional.get(1)
        && options.kind() == "object"
    {
        let (fields, opaque) = extract_body(*options, ctx.source, &format!("service:{prefix}"));
        payload_fields = fields;
        payload_opaque = opaque;
    }
    let mut call = ClientCall::literal();
    call.method = verb.to_uppercase();
    call.path = path;
    call.payload_fields = payload_fields;
    call.payload_opaque = payload_opaque;
    call.query_params = query_params;
    call.caller = format!("service:{prefix}");
    ctx.file.clone_into(&mut call.file);
    call.line = line_of(call_node);
    call.dynamic = dynamic;
    call.snippet = snippet(call_node, ctx.source);
    parsed.calls.push(call);
}

/// Extract `gql`/`graphql` tagged template documents from a TS/JS/Svelte source.
///
/// `${IDENT}` fragment interpolations are resolved against other module-level template constants
/// in the same file (depth <= 6), matching the reference parser.
#[must_use]
pub fn parse_gql_documents(source: &str, file: &str) -> Vec<GqlDocument> {
    let mut templates: BTreeMap<String, String> = BTreeMap::new();
    for caps in TEMPLATE_CONSTANT.captures_iter(source) {
        if let (Some(name), Some(body)) = (caps.get(1), caps.get(2)) {
            templates.insert(name.as_str().to_owned(), body.as_str().to_owned());
        }
    }
    let mut docs = Vec::new();
    for caps in GQL_DOCUMENT.captures_iter(source) {
        let Some(name) = caps.get(1) else {
            continue;
        };
        let Some(body) = caps.get(2) else {
            continue;
        };
        let match_start = caps.get(0).map_or(0, |m| m.start());
        let line =
            u32::try_from(source[..match_start].matches('\n').count() + 1).unwrap_or(u32::MAX);
        let resolved = resolve_interpolations(body.as_str(), &templates, 0);
        docs.push(GqlDocument {
            name: name.as_str().to_owned(),
            text: resolved,
            file: file.to_owned(),
            line,
        });
    }
    docs
}

fn resolve_interpolations(
    text: &str,
    templates: &BTreeMap<String, String>,
    depth: usize,
) -> String {
    if depth > 6 {
        return text.to_owned();
    }
    INTERPOLATION
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let ident = caps.get(1).map_or("", |m| m.as_str());
            if let Some(replacement) = templates.get(ident) {
                resolve_interpolations(replacement, templates, depth + 1)
            } else {
                caps.get(0).map_or(String::new(), |m| m.as_str().to_owned())
            }
        })
        .into_owned()
}
