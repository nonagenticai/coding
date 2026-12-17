//! The `dead_surface` contract mode: declared routes vs. attributed consumers.
//!
//! Manifest sources: committed route manifests (`*-baseline.json`, route lists), `OpenAPI` JSON
//! specs (or, when neither exists, declared `FastAPI` route markers). Consumers: Python clients,
//! TS/Svelte frontend calls, GraphQL resolver REST calls (attributing) and the generated
//! supergraph (`@httpOperation`, provenance only). Semantics follow the reference
//! `reconcile_dead_surface.py`, `check_dead_surface_ratchet.py`, `scan_frontend_consumers.py`,
//! `scan_graphql_consumers.py` and `scan_supergraph_consumers.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::contracts::openapi;
use crate::contracts::paths::{normalize_surface_path, root_cause};
use crate::contracts::python_client;
use crate::contracts::python_routes;
use crate::contracts::report::{
    AllowlistReport, ConsumerRef, Location, OrphanConsumer, RatchetReport, Report, RouteOutcome,
    ServiceRatchetDiff, Violation,
};
use crate::contracts::scan::{LoadedTree, is_test_path};
use crate::contracts::ts;
use crate::contracts::types::has_extension;

/// Axes that prove a route is reachable from hand-written code.
pub const ATTRIBUTING_AXES: &[&str] = &["python", "frontend", "graphql"];
/// Provenance-only axes (never attribute consumption).
pub const PROVENANCE_ONLY_AXES: &[&str] = &["supergraph"];
/// Infra paths always considered consumed.
const AUTO_ALLOW_PREFIXES: &[&str] = &[
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/live",
    "/livez",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/_internal/metrics",
];

static RESOLVER_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)clients\.(?P<svc>\w+)\s*\.\s*(?P<method>GET|POST|PUT|PATCH|DELETE)\s*\(\s*(?:'(?P<sq>[^']+)'|"(?P<dq>[^"]+)"|`(?P<bt>[^`]+)`)"#,
    )
    .unwrap_or_else(|_| fallback_regex())
});
static ALIAS_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:const|let|var)\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*clients\.(?P<svc>\w+)\b",
    )
    .unwrap_or_else(|_| fallback_regex())
});
static HTTP_OP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)@httpOperation\(\s*(?P<body>(?:[^()]|\([^()]*\))*?)\s*\)")
        .unwrap_or_else(|_| fallback_regex())
});
static SUBGRAPH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"subgraph\s*:\s*"(?P<subgraph>[^"]+)""#).unwrap_or_else(|_| fallback_regex())
});
static HTTP_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"path\s*:\s*"(?P<path>[^"]+)""#).unwrap_or_else(|_| fallback_regex())
});
static HTTP_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"httpMethod\s*:\s*(?P<method>[A-Z_]+)").unwrap_or_else(|_| fallback_regex())
});
static FIELD_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:").unwrap_or_else(|_| fallback_regex())
});
static FUNCTION_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:export\s+)?(?:async\s+)?(?:function|const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)")
        .unwrap_or_else(|_| fallback_regex())
});

fn fallback_regex() -> Regex {
    Regex::new("$^").unwrap_or_else(|_| panic!("empty regex is valid"))
}

#[derive(Debug, Clone)]
struct DeclaredRoute {
    service: String,
    method: String,
    path: String,
    normalized: String,
    name: String,
    tags: Vec<String>,
    consumers: Vec<ConsumerRef>,
    allowlist_reason: Option<String>,
}

impl DeclaredRoute {
    fn attributing_consumers(&self) -> impl Iterator<Item = &ConsumerRef> {
        self.consumers
            .iter()
            .filter(|consumer| ATTRIBUTING_AXES.contains(&consumer.axis.as_str()))
    }

    fn is_consumed(&self) -> bool {
        self.attributing_consumers().next().is_some()
    }

    fn is_supergraph_only(&self) -> bool {
        !self.is_consumed() && !self.consumers.is_empty()
    }

    fn classification(&self) -> &'static str {
        if self.is_consumed() {
            "consumed"
        } else if self.allowlist_reason.is_some() {
            "allowlisted"
        } else {
            "dead"
        }
    }
}

#[derive(Debug, Clone)]
struct ConsumerCall {
    axis: String,
    method: String,
    path: String,
    normalized: String,
    target_service: Option<String>,
    caller: String,
    file: String,
    line: u32,
}

/// Run the `dead_surface` mode over the loaded source tree.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one linear discovery/reconcile pipeline.
pub fn run(tree: &LoadedTree) -> Report {
    let mut report = Report::new("dead_surface");
    report.summary.files_scanned = tree.texts.len();
    report.summary.files_skipped = tree.skipped;
    if !tree.complete {
        report.complete = false;
        report.note(tree.incomplete_reason());
    }

    // Syntax checks on source files: a consumer file that fails to parse must not read as clean.
    for (file, text) in &tree.texts {
        if has_extension(file, "py") {
            if let Some((line, message)) = python_client::syntax_error(text) {
                record_syntax(&mut report, "python", file, line, &message);
            }
        } else if is_ts_like(file)
            && let Some((line, message)) = ts::syntax_error(text, file)
        {
            record_syntax(
                &mut report,
                if file.ends_with(".svelte") {
                    "svelte"
                } else {
                    "typescript"
                },
                file,
                line,
                &message,
            );
        }
    }

    let mut declared = discover_declared_routes(tree, &mut report);
    if declared.is_empty() {
        report.note(
            "no declared routes were discovered (expected an OpenAPI spec, route manifest or \
             FastAPI route markers)",
        );
        report.complete = false;
    }
    let services: Vec<String> = declared
        .iter()
        .map(|route| route.service.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut consumers: Vec<ConsumerCall> = Vec::new();
    collect_python_consumers(tree, &services, &mut consumers);
    collect_frontend_consumers(tree, &services, &mut consumers);
    collect_graphql_consumers(tree, &services, &mut consumers);
    collect_supergraph_consumers(tree, &services, &mut consumers);

    let mut orphans: Vec<OrphanConsumer> = Vec::new();
    attach_consumers(&mut declared, &consumers, &mut orphans);
    orphans.sort_by(|a, b| {
        (&a.axis, &a.method, &a.normalized, &a.file, a.line).cmp(&(
            &b.axis,
            &b.method,
            &b.normalized,
            &b.file,
            b.line,
        ))
    });
    report.summary.orphan_consumers = orphans.len();

    let allowlist_report = load_and_apply_allowlist(tree, &mut declared, &mut report);
    // Recompute after allowlist application.
    declared
        .sort_by(|a, b| (&a.service, &a.path, &a.method).cmp(&(&b.service, &b.path, &b.method)));

    let mut total_consumed = 0usize;
    let mut total_allowlisted = 0usize;
    let mut total_dead = 0usize;
    let mut total_supergraph_only = 0usize;
    let mut per_service_dead: BTreeMap<String, usize> = BTreeMap::new();
    for service in &services {
        per_service_dead.insert(service.clone(), 0);
    }
    for route in &declared {
        let mut axes: Vec<String> = route
            .consumers
            .iter()
            .map(|consumer| consumer.axis.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        axes.sort();
        let mut attributing: Vec<String> = route
            .attributing_consumers()
            .map(|consumer| consumer.axis.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        attributing.sort();
        let classification = route.classification();
        match classification {
            "consumed" => total_consumed += 1,
            "allowlisted" => total_allowlisted += 1,
            _ => {
                total_dead += 1;
                *per_service_dead.entry(route.service.clone()).or_insert(0) += 1;
            }
        }
        if route.is_supergraph_only() {
            total_supergraph_only += 1;
        }
        let mut consumers_sorted = route.consumers.clone();
        consumers_sorted.sort_by(|a, b| {
            (&a.axis, &a.file, a.line, &a.caller).cmp(&(&b.axis, &b.file, b.line, &b.caller))
        });
        report.routes.push(RouteOutcome {
            service: route.service.clone(),
            method: route.method.clone(),
            path: route.path.clone(),
            normalized: route.normalized.clone(),
            name: route.name.clone(),
            tags: route.tags.clone(),
            consumers: consumers_sorted,
            consumer_axes: axes,
            attributing_axes: attributing,
            supergraph_only: route.is_supergraph_only(),
            allowlist_reason: route.allowlist_reason.clone(),
            classification: classification.to_owned(),
        });
    }
    report.summary.declared_routes = declared.len();
    report.summary.consumed = total_consumed;
    report.summary.allowlisted = total_allowlisted;
    report.summary.dead = total_dead;
    report.summary.supergraph_only = total_supergraph_only;
    report.allowlist = Some(allowlist_report);
    report.orphans = orphans;
    report.ratchet = Some(load_and_check_ratchet(
        tree,
        &services,
        total_dead,
        &per_service_dead,
        &mut report,
    ));
    report.finish();
    report
}

fn record_syntax(report: &mut Report, kind: &str, file: &str, line: u32, message: &str) {
    report.parse_error(kind, file, Some(line), message);
    report.fail(
        Violation::new(
            "FAIL",
            "python3_syntax",
            format!("SyntaxError in {file} line {line}: {message}"),
        )
        .root_cause(root_cause::SYNTAX_ERROR)
        .server(Location::client(file, line, None))
        .evidence(message),
    );
}

fn record_parse(report: &mut Report, kind: &str, file: &str, message: &str) {
    report.parse_error(kind, file, None, message);
    report.fail(
        Violation::new(
            "FAIL",
            "parse_error",
            format!("Could not parse {file}: {message}"),
        )
        .root_cause(root_cause::SYNTAX_ERROR)
        .server(Location::client(file, 1, None))
        .evidence(message),
    );
}

fn is_ts_like(file: &str) -> bool {
    [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte"]
        .iter()
        .any(|suffix| file.ends_with(suffix))
        && !file.ends_with(".d.ts")
}

// ---------------------------------------------------------------------------
// Declared route discovery
// ---------------------------------------------------------------------------

fn normalize_service_name(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_owned()
}

fn add_declared(
    map: &mut BTreeMap<(String, String, String), DeclaredRoute>,
    service: &str,
    method: &str,
    path: &str,
    name: &str,
    tags: Vec<String>,
) {
    let method = method.to_uppercase();
    let normalized = normalize_surface_path(path);
    let key = (service.to_owned(), method.clone(), normalized.clone());
    let candidate = DeclaredRoute {
        service: service.to_owned(),
        method,
        path: path.to_owned(),
        normalized,
        name: name.to_owned(),
        tags,
        consumers: Vec::new(),
        allowlist_reason: None,
    };
    match map.get(&key) {
        Some(existing) if !existing.path.ends_with('/') || candidate.path.ends_with('/') => {}
        _ => {
            map.insert(key, candidate);
        }
    }
}

fn openapi_service_name(file: &str, value: &Value) -> String {
    let parent = file.rsplit_once('/').map(|(parent, _)| parent);
    let basename = file.rsplit('/').next().unwrap_or(file);
    if (basename.to_lowercase().starts_with("openapi")
        || basename.to_lowercase().contains("swagger"))
        && let Some(parent) = parent
        && !parent.is_empty()
    {
        return parent.rsplit('/').next().unwrap_or(parent).to_owned();
    }
    if let Some(title) = value
        .get("info")
        .and_then(|info| info.get("title"))
        .and_then(Value::as_str)
        && !title.trim().is_empty()
    {
        return normalize_service_name(title);
    }
    if let Some(parent) = parent
        && !parent.is_empty()
    {
        return parent.rsplit('/').next().unwrap_or(parent).to_owned();
    }
    file.strip_suffix(".json").unwrap_or(file).to_owned()
}

#[allow(clippy::too_many_lines)] // reason: linear manifest discovery pipeline over the loaded tree.
fn discover_declared_routes(tree: &LoadedTree, report: &mut Report) -> Vec<DeclaredRoute> {
    let mut map: BTreeMap<(String, String, String), DeclaredRoute> = BTreeMap::new();
    for (file, text) in &tree.texts {
        if !has_extension(file, "json") {
            continue;
        }
        let lower = file.to_lowercase();
        if lower.contains("allowlist") || lower.contains("dead_surface_baseline") {
            continue;
        }
        let name_hint = lower.contains("manifest")
            || lower.contains("route")
            || lower.contains("openapi")
            || lower.contains("swagger")
            || lower.ends_with("-baseline.json");
        let value = match serde_json::from_str::<Value>(text) {
            Ok(value) => value,
            Err(error) => {
                if name_hint {
                    record_parse(report, "json", file, &format!("invalid JSON: {error}"));
                }
                continue;
            }
        };
        if openapi::is_openapi(&value) {
            let service = openapi_service_name(file, &value);
            if let Ok((routes, _)) = openapi::parse_openapi(&value, file) {
                for route in routes {
                    add_declared(
                        &mut map,
                        &service,
                        &route.method,
                        &route.path,
                        route.handler.as_deref().unwrap_or(""),
                        Vec::new(),
                    );
                }
            }
            continue;
        }
        // Skip flow declarations, allowlists and ratchet baselines.
        if value.get("flows").is_some() || value.get("entries").is_some() {
            continue;
        }
        if let Some(routes) = value.get("routes").and_then(Value::as_array) {
            let service_field = value
                .get("service")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let stem = file
                .rsplit('/')
                .next()
                .unwrap_or(file)
                .trim_end_matches(".json")
                .trim_end_matches("-baseline")
                .trim_end_matches("-manifest")
                .trim_end_matches("-routes");
            for route in routes {
                let Some(route_obj) = route.as_object() else {
                    continue;
                };
                let service = route_obj
                    .get("service")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| service_field.clone())
                    .unwrap_or_else(|| stem.to_owned());
                let Some(method) = route_obj.get("method").and_then(Value::as_str) else {
                    continue;
                };
                let Some(path) = route_obj.get("path").and_then(Value::as_str) else {
                    continue;
                };
                let name = route_obj.get("name").and_then(Value::as_str).unwrap_or("");
                let tags = route_obj
                    .get("tags")
                    .and_then(Value::as_array)
                    .map_or_default(|tags| {
                        tags.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    });
                add_declared(&mut map, &service, method, path, name, tags);
            }
            continue;
        }
        if let Some(services) = value.get("services").and_then(Value::as_object) {
            for (service, payload) in services {
                let routes = payload
                    .as_array()
                    .or_else(|| payload.get("routes").and_then(Value::as_array));
                let Some(routes) = routes else {
                    continue;
                };
                for route in routes {
                    let Some(route_obj) = route.as_object() else {
                        continue;
                    };
                    let Some(method) = route_obj.get("method").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(path) = route_obj.get("path").and_then(Value::as_str) else {
                        continue;
                    };
                    let name = route_obj.get("name").and_then(Value::as_str).unwrap_or("");
                    let tags = route_obj
                        .get("tags")
                        .and_then(Value::as_array)
                        .map_or_default(|tags| {
                            tags.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        });
                    add_declared(&mut map, service, method, path, name, tags);
                }
            }
        }
    }

    // Fallback: declared FastAPI route markers, grouped by service directory.
    if map.is_empty() {
        let external = python_routes::external_prefixes(&tree.texts);
        for (file, text) in &tree.texts {
            if !has_extension(file, "py")
                || !(text.contains("APIRouter")
                    || text.contains("@router")
                    || text.contains("add_api_route"))
            {
                continue;
            }
            let prefix = external.get(file).map_or("", String::as_str);
            let routes = python_routes::parse_routes(text, file, prefix);
            if routes.is_empty() {
                continue;
            }
            let service = service_from_path(file);
            for route in routes {
                add_declared(
                    &mut map,
                    &service,
                    &route.method,
                    &route.path,
                    route.handler.as_deref().unwrap_or(""),
                    Vec::new(),
                );
            }
        }
        if !map.is_empty() {
            report.note(
                "declared routes came from FastAPI route markers (no manifest/OpenAPI found)",
            );
        }
    }
    map.into_values().collect()
}

fn service_from_path(file: &str) -> String {
    let parts: Vec<&str> = file.split('/').collect();
    if parts.len() >= 3 && parts[1] == "src" {
        return parts[0].to_owned();
    }
    if parts.len() == 1 {
        return "<root>".to_owned();
    }
    if matches!(parts[0], "src" | "app" | "api") {
        return "<root>".to_owned();
    }
    parts[0].to_owned()
}

// ---------------------------------------------------------------------------
// Consumers
// ---------------------------------------------------------------------------

fn service_from_base_var(var: &str, services: &[String]) -> Option<String> {
    let lower = var.to_lowercase();
    for service in services {
        let normalized = normalize_service_name(service);
        let short = normalized.strip_prefix("specra-").unwrap_or(&normalized);
        if short.is_empty() {
            continue;
        }
        let short_compact: String = short.chars().filter(|c| *c != '-').collect();
        let var_compact: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
        if var_compact.contains(&short_compact) {
            return Some(service.clone());
        }
    }
    None
}

fn service_from_short_name(short: &str, services: &[String]) -> Option<String> {
    let normalized = normalize_service_name(short);
    for service in services {
        let candidate = normalize_service_name(service);
        let stripped = candidate.strip_prefix("specra-").unwrap_or(&candidate);
        if stripped == normalized || candidate == normalized {
            return Some(service.clone());
        }
    }
    None
}

fn collect_python_consumers(tree: &LoadedTree, services: &[String], out: &mut Vec<ConsumerCall>) {
    for (file, text) in &tree.texts {
        if !has_extension(file, "py") || is_test_path(file) {
            continue;
        }
        let parsed = python_client::parse_clients(text, file);
        for call in parsed.calls {
            if call.path.starts_with("@wrapper/") || call.path.is_empty() {
                continue;
            }
            let target = call
                .base_url_var
                .as_deref()
                .and_then(|var| service_from_base_var(var, services));
            out.push(ConsumerCall {
                axis: "python".to_owned(),
                method: call.method.to_uppercase(),
                normalized: normalize_surface_path(&call.path),
                path: call.path,
                target_service: target,
                caller: call.caller,
                file: call.file,
                line: call.line,
            });
        }
    }
}

fn collect_frontend_consumers(tree: &LoadedTree, services: &[String], out: &mut Vec<ConsumerCall>) {
    const SKIP_NAMES: &[&str] = &[
        "client.ts",
        "client-factory.ts",
        "graphql-client.ts",
        "fetch-with-auth.ts",
    ];
    for (file, text) in &tree.texts {
        if !is_ts_like(file) || is_test_path(file) {
            continue;
        }
        let basename = file.rsplit('/').next().unwrap_or(file);
        if SKIP_NAMES.contains(&basename) {
            continue;
        }
        if file.to_lowercase().contains("/resolvers/") {
            continue; // Handled by the GraphQL resolver axis.
        }
        let parsed = ts::parse_clients(text, file);
        for call in parsed.calls {
            if call.path.is_empty() {
                continue;
            }
            let target = call
                .base_url_var
                .as_deref()
                .and_then(|var| service_from_base_var(var, services));
            out.push(ConsumerCall {
                axis: "frontend".to_owned(),
                method: call.method.to_uppercase(),
                normalized: normalize_surface_path(&call.path),
                path: call.path,
                target_service: target,
                caller: call.caller,
                file: call.file,
                line: call.line,
            });
        }
    }
}

fn line_at(source: &str, byte_index: usize) -> u32 {
    u32::try_from(source[..byte_index.min(source.len())].matches('\n').count() + 1)
        .unwrap_or(u32::MAX)
}

fn nearest_symbol(source: &str, byte_index: usize) -> String {
    let prefix = &source[..byte_index.min(source.len())];
    let mut last = String::new();
    for caps in FUNCTION_DECL.captures_iter(prefix) {
        if let Some(name) = caps.get(1) {
            name.as_str().clone_into(&mut last);
        }
    }
    if last.is_empty() {
        "<module>".to_owned()
    } else {
        last
    }
}

fn collect_graphql_consumers(tree: &LoadedTree, services: &[String], out: &mut Vec<ConsumerCall>) {
    for (file, text) in &tree.texts {
        if !is_ts_like(file) || is_test_path(file) {
            continue;
        }
        if !text.contains("clients.") {
            continue;
        }
        for caps in RESOLVER_CALL.captures_iter(text) {
            let Some(whole) = caps.get(0) else {
                continue;
            };
            let svc = caps.name("svc").map_or("", |m| m.as_str());
            let method = caps.name("method").map_or("GET", |m| m.as_str());
            let path = caps
                .name("sq")
                .or_else(|| caps.name("dq"))
                .or_else(|| caps.name("bt"))
                .map_or("", |m| m.as_str());
            if path.is_empty() {
                continue;
            }
            let target = service_from_short_name(svc, services);
            out.push(ConsumerCall {
                axis: "graphql".to_owned(),
                method: method.to_uppercase(),
                normalized: normalize_surface_path(path),
                path: path.to_owned(),
                target_service: target,
                caller: nearest_symbol(text, whole.start()),
                file: file.clone(),
                line: line_at(text, whole.start()),
            });
        }
        // Aliased client form: `const coreClient = clients.core as ...`.
        let mut aliases: BTreeMap<String, String> = BTreeMap::new();
        for caps in ALIAS_DECL.captures_iter(text) {
            if let (Some(alias), Some(svc)) = (caps.name("alias"), caps.name("svc")) {
                aliases.insert(alias.as_str().to_owned(), svc.as_str().to_owned());
            }
        }
        for (alias, svc) in aliases {
            if alias == "clients" {
                continue;
            }
            let pattern = format!(
                r#"(?s)\b{}\s*\.\s*(GET|POST|PUT|PATCH|DELETE)\s*\(\s*(?:'([^']+)'|"([^"]+)"|`([^`]+)`)"#,
                regex::escape(&alias)
            );
            if let Ok(re) = Regex::new(&pattern) {
                for caps in re.captures_iter(text) {
                    let Some(whole) = caps.get(0) else {
                        continue;
                    };
                    let method = caps.get(1).map_or("GET", |m| m.as_str());
                    let path = caps
                        .get(2)
                        .or_else(|| caps.get(3))
                        .or_else(|| caps.get(4))
                        .map_or("", |m| m.as_str());
                    if path.is_empty() {
                        continue;
                    }
                    out.push(ConsumerCall {
                        axis: "graphql".to_owned(),
                        method: method.to_uppercase(),
                        normalized: normalize_surface_path(path),
                        path: path.to_owned(),
                        target_service: service_from_short_name(&svc, services),
                        caller: nearest_symbol(text, whole.start()),
                        file: file.clone(),
                        line: line_at(text, whole.start()),
                    });
                }
            }
        }
    }
}

fn collect_supergraph_consumers(
    tree: &LoadedTree,
    services: &[String],
    out: &mut Vec<ConsumerCall>,
) {
    for (file, text) in &tree.texts {
        if !(file.ends_with("supergraph.graphql") || text.contains("@httpOperation(")) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for caps in HTTP_OP.captures_iter(text) {
            let Some(whole) = caps.get(0) else {
                continue;
            };
            let body = caps.name("body").map_or("", |m| m.as_str());
            let Some(path) = HTTP_PATH
                .captures(body)
                .and_then(|c| c.name("path"))
                .map(|m| m.as_str())
            else {
                continue;
            };
            let method = HTTP_METHOD
                .captures(body)
                .and_then(|c| c.name("method"))
                .map_or("GET", |m| m.as_str())
                .to_uppercase();
            let subgraph = SUBGRAPH
                .captures(body)
                .and_then(|c| c.name("subgraph"))
                .map(|m| m.as_str());
            let target = subgraph.and_then(|name| service_from_short_name(name, services));
            let start_line = line_at(text, whole.start());
            let mut field_name = String::new();
            let line_index = start_line.saturating_sub(1) as usize;
            for back in 1..=4 {
                if let Some(index) = line_index.checked_sub(back)
                    && let Some(line) = lines.get(index)
                    && let Some(caps) = FIELD_NAME.captures(line)
                {
                    field_name = caps
                        .name("name")
                        .map_or(String::new(), |m| m.as_str().to_owned());
                    break;
                }
            }
            out.push(ConsumerCall {
                axis: "supergraph".to_owned(),
                method,
                normalized: normalize_surface_path(path),
                path: path.to_owned(),
                target_service: target,
                caller: field_name,
                file: file.clone(),
                line: start_line,
            });
        }
    }
}

fn attach_consumers(
    declared: &mut [DeclaredRoute],
    consumers: &[ConsumerCall],
    orphans: &mut Vec<OrphanConsumer>,
) {
    let mut exact: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
    let mut any_service: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (index, route) in declared.iter().enumerate() {
        exact
            .entry((
                route.service.clone(),
                route.method.clone(),
                route.normalized.clone(),
            ))
            .or_default()
            .push(index);
        any_service
            .entry((route.method.clone(), route.normalized.clone()))
            .or_default()
            .push(index);
    }
    for consumer in consumers {
        let matched: Vec<usize> = if let Some(service) = &consumer.target_service {
            exact
                .get(&(
                    service.clone(),
                    consumer.method.clone(),
                    consumer.normalized.clone(),
                ))
                .cloned()
                .unwrap_or_default()
        } else {
            any_service
                .get(&(consumer.method.clone(), consumer.normalized.clone()))
                .cloned()
                .unwrap_or_default()
        };
        if matched.is_empty() {
            orphans.push(OrphanConsumer {
                axis: consumer.axis.clone(),
                target_service: consumer.target_service.clone(),
                method: consumer.method.clone(),
                path: consumer.path.clone(),
                normalized: consumer.normalized.clone(),
                caller: consumer.caller.clone(),
                file: consumer.file.clone(),
                line: consumer.line,
            });
            continue;
        }
        for index in matched {
            declared[index].consumers.push(ConsumerRef {
                axis: consumer.axis.clone(),
                caller: consumer.caller.clone(),
                file: consumer.file.clone(),
                line: consumer.line,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Allowlist
// ---------------------------------------------------------------------------

fn find_named_file(tree: &LoadedTree, names: &[&str], preferred: &[&str]) -> Option<String> {
    for candidate in preferred {
        if tree.texts.contains_key(*candidate) {
            return Some((*candidate).to_owned());
        }
    }
    let mut matches: Vec<String> = tree
        .texts
        .keys()
        .filter(|file| {
            let basename = file.rsplit('/').next().unwrap_or(file);
            names.contains(&basename)
        })
        .cloned()
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn auto_allow(path: &str) -> Option<String> {
    if path == "/" {
        return Some("root handler".to_owned());
    }
    for prefix in AUTO_ALLOW_PREFIXES {
        if path == *prefix || path.starts_with(&format!("{prefix}/")) {
            return Some(format!("infra surface ({prefix})"));
        }
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: one linear allowlist parse and application pass.
fn load_and_apply_allowlist(
    tree: &LoadedTree,
    declared: &mut [DeclaredRoute],
    report: &mut Report,
) -> AllowlistReport {
    let mut allowlist = AllowlistReport {
        file: None,
        entries: 0,
        issues: Vec::new(),
        valid: true,
    };
    let path = find_named_file(
        tree,
        &["dead_surface_allowlist.json"],
        &[
            "contracts/dead_surface_allowlist.json",
            ".contracts/dead_surface_allowlist.json",
            "dead_surface_allowlist.json",
        ],
    );
    let mut curated: BTreeMap<(String, String, String), String> = BTreeMap::new();
    if let Some(path) = &path {
        allowlist.file = Some(path.clone());
        let Some(text) = tree.texts.get(path) else {
            return allowlist;
        };
        match serde_json::from_str::<Value>(text) {
            Ok(value) => {
                let entries = value.get("entries").and_then(Value::as_array);
                match entries {
                    None => {
                        allowlist
                            .issues
                            .push(format!("{path}: 'entries' must be a list"));
                    }
                    Some(entries) => {
                        for (index, raw) in entries.iter().enumerate() {
                            let Some(entry) = raw.as_object() else {
                                allowlist
                                    .issues
                                    .push(format!("{path}: entry #{index} is not an object"));
                                continue;
                            };
                            let service = entry.get("service").and_then(Value::as_str);
                            let method = entry.get("method").and_then(Value::as_str);
                            let route_path = entry.get("path").and_then(Value::as_str);
                            let missing: Vec<&str> = [
                                ("service", service),
                                ("method", method),
                                ("path", route_path),
                            ]
                            .iter()
                            .filter(|(_, value)| value.is_none_or(|v| v.trim().is_empty()))
                            .map(|(name, _)| *name)
                            .collect();
                            if !missing.is_empty() {
                                allowlist.issues.push(format!(
                                    "{path}: entry #{index} missing required field(s): {missing:?}"
                                ));
                                continue;
                            }
                            let reason = entry.get("reason").and_then(Value::as_str);
                            let Some(reason) = reason.filter(|reason| !reason.trim().is_empty())
                            else {
                                allowlist.issues.push(format!(
                                    "{path}: entry #{index} ({} {}) has no 'reason'. Every allowlist entry needs a one-line human justification.",
                                    method.unwrap_or(""),
                                    route_path.unwrap_or("")
                                ));
                                continue;
                            };
                            let key = (
                                service.unwrap_or_default().to_owned(),
                                method.unwrap_or_default().to_uppercase(),
                                normalize_surface_path(route_path.unwrap_or_default()),
                            );
                            if curated.contains_key(&key) {
                                allowlist
                                    .issues
                                    .push(format!("{path}: duplicate entry for {key:?}"));
                                continue;
                            }
                            curated.insert(key, reason.trim().to_owned());
                        }
                    }
                }
            }
            Err(error) => {
                allowlist
                    .issues
                    .push(format!("{path}: invalid JSON: {error}"));
                record_parse(report, "json", path, &format!("invalid JSON: {error}"));
            }
        }
    }
    allowlist.entries = curated.len();
    allowlist.valid = allowlist.issues.is_empty();
    for issue in &allowlist.issues {
        report.fail(
            Violation::new("FAIL", "allowlist_invalid", issue.clone())
                .root_cause(root_cause::ALLOWLIST_INVALID)
                .server(Location::client(
                    path.as_deref().unwrap_or("<allowlist>"),
                    1,
                    None,
                ))
                .suggestion(
                    "Every allowlist entry needs service, method, path and a non-empty human reason",
                )
                .evidence(issue.clone()),
        );
    }
    for route in declared.iter_mut() {
        if route.is_consumed() {
            continue;
        }
        let key = (
            route.service.clone(),
            route.method.clone(),
            route.normalized.clone(),
        );
        if let Some(reason) = curated.get(&key) {
            route.allowlist_reason = Some(reason.clone());
            continue;
        }
        if let Some(reason) = auto_allow(&route.path) {
            route.allowlist_reason = Some(reason);
        }
    }
    allowlist
}

// ---------------------------------------------------------------------------
// Ratchet
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)] // reason: one linear ratchet load and diff pass.
fn load_and_check_ratchet(
    tree: &LoadedTree,
    services: &[String],
    current_total_dead: usize,
    per_service_dead: &BTreeMap<String, usize>,
    report: &mut Report,
) -> RatchetReport {
    let mut ratchet = RatchetReport {
        file: None,
        present: false,
        baseline_total_dead: None,
        current_total_dead,
        total_delta: None,
        improved: false,
        per_service: Vec::new(),
        failures: Vec::new(),
        passed: true,
    };
    let path = find_named_file(
        tree,
        &["dead_surface_baseline.json"],
        &[
            "contracts/dead_surface_baseline.json",
            ".contracts/dead_surface_baseline.json",
            "dead_surface_baseline.json",
        ],
    );
    let Some(path) = path else {
        report.note("no dead-surface ratchet baseline found; ratchet not checked");
        return ratchet;
    };
    ratchet.file = Some(path.clone());
    let Some(text) = tree.texts.get(&path) else {
        return ratchet;
    };
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            let message = format!("{path}: invalid JSON: {error}");
            ratchet.failures.push(message.clone());
            ratchet.passed = false;
            record_parse(report, "json", &path, &format!("invalid JSON: {error}"));
            return ratchet;
        }
    };
    let Some(baseline_total) = value
        .get("total_dead")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
    else {
        let message = format!("{path}: missing or invalid total_dead");
        ratchet.failures.push(message);
        ratchet.passed = false;
        return ratchet;
    };
    ratchet.present = true;
    ratchet.baseline_total_dead = Some(baseline_total);
    let baseline_per_service: BTreeMap<String, usize> = value
        .get("per_service")
        .and_then(Value::as_object)
        .map_or_default(|map| {
            map.iter()
                .filter_map(|(key, value)| {
                    value
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .map(|n| (key.clone(), n))
                })
                .collect()
        });

    if let Some(expected_services) = value.get("services").and_then(Value::as_array) {
        let expected: BTreeSet<String> = expected_services
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let reported: BTreeSet<String> = services.iter().cloned().collect();
        if expected != reported {
            let missing: Vec<&String> = expected.difference(&reported).collect();
            let extra: Vec<&String> = reported.difference(&expected).collect();
            ratchet.failures.push(format!(
                "report does not match declared services (missing={missing:?}, unexpected={extra:?}); regenerate the report"
            ));
        }
    }
    let current_i64 = i64::try_from(current_total_dead).unwrap_or(i64::MAX);
    let baseline_i64 = i64::try_from(baseline_total).unwrap_or(i64::MAX);
    ratchet.total_delta = Some(current_i64 - baseline_i64);
    ratchet.improved = current_total_dead < baseline_total;
    if current_total_dead > baseline_total {
        ratchet.failures.push(format!(
            "total dead surface ROSE: {current_total_dead} > baseline {baseline_total}"
        ));
    }
    let all_services: BTreeSet<String> = per_service_dead
        .keys()
        .chain(baseline_per_service.keys())
        .cloned()
        .collect();
    for service in all_services {
        let current = per_service_dead.get(&service).copied().unwrap_or(0);
        let baseline = baseline_per_service.get(&service).copied().unwrap_or(0);
        let delta = i64::try_from(current).unwrap_or(i64::MAX)
            - i64::try_from(baseline).unwrap_or(i64::MAX);
        if current > baseline {
            ratchet.failures.push(format!(
                "{service}: dead surface ROSE {baseline} -> {current}"
            ));
        }
        ratchet.per_service.push(ServiceRatchetDiff {
            service,
            baseline,
            current,
            delta,
        });
    }
    ratchet.passed = ratchet.failures.is_empty();
    for failure in &ratchet.failures {
        report.fail(
            Violation::new("FAIL", "ratchet_regression", failure.clone())
                .root_cause(root_cause::RATCHET_REGRESSION)
                .server(Location::client(&path, 1, None))
                .suggestion(
                    "Reduce dead surface, or re-baseline after review; the scanner never updates \
                     the committed baseline",
                )
                .evidence(failure.clone()),
        );
    }
    ratchet
}
