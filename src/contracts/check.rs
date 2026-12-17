//! The `check` contract mode: compare client calls against declared service surface.
//!
//! Translates the reference `ContractScanner.scan_sources` / `scan_ts_contract` check pipeline:
//! route path, HTTP method, request fields, response fields, query parameters and status codes,
//! with path normalization, closest-route suggestions and root-cause labels.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::openapi;
use crate::contracts::paths::{self, root_cause};
use crate::contracts::python_client;
use crate::contracts::python_routes;
use crate::contracts::report::{Location, Report, Violation};
use crate::contracts::scan::LoadedTree;
use crate::contracts::ts;
use crate::contracts::types::{ClientCall, RouteDefinition, ServiceSchema, has_extension};

/// Run the `check` mode over the loaded source tree.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one linear pipeline mirroring the reference checks.
pub fn run(tree: &LoadedTree) -> Report {
    let mut report = Report::new("check");
    report.summary.files_scanned = tree.texts.len();
    report.summary.files_skipped = tree.skipped;
    if !tree.complete {
        report.complete = false;
        report.note(tree.incomplete_reason());
    }

    // 1. Syntax validation: parse errors are reported and never a pass.
    for (file, text) in &tree.texts {
        if has_extension(file, "py") {
            if let Some((line, message)) = python_client::syntax_error(text) {
                record_syntax_error(&mut report, "python", file, line, &message);
            }
        } else if is_ts_like(file)
            && let Some((line, message)) = ts::syntax_error(text, file)
        {
            let kind = if file.ends_with(".svelte") {
                "svelte"
            } else {
                "typescript"
            };
            record_syntax_error(&mut report, kind, file, line, &message);
        }
    }

    // 2. Routes and schemas from FastAPI decorators and OpenAPI specs.
    let external_prefixes = python_routes::external_prefixes(&tree.texts);
    let mut routes: Vec<RouteDefinition> = Vec::new();
    let mut schema = ServiceSchema::default();
    let mut route_files: BTreeSet<String> = BTreeSet::new();
    for (file, text) in &tree.texts {
        if has_extension(file, "py") {
            let parsed = python_routes::parse_schemas(text, file);
            schema.merge(parsed);
            if looks_like_routes(text) {
                let prefix = external_prefixes.get(file).map_or("", String::as_str);
                let parsed_routes = python_routes::parse_routes(text, file, prefix);
                if !parsed_routes.is_empty() {
                    route_files.insert(file.clone());
                    routes.extend(parsed_routes);
                }
            }
        } else if is_openapi_candidate(file, text) {
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(value) if openapi::is_openapi(&value) => {
                    match openapi::parse_openapi(&value, file) {
                        Ok((oa_routes, oa_schema)) => {
                            route_files.insert(file.clone());
                            routes.extend(oa_routes);
                            schema.merge(oa_schema);
                        }
                        Err(message) => {
                            record_parse_error(&mut report, "openapi", file, None, &message);
                        }
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    record_parse_error(
                        &mut report,
                        "json",
                        file,
                        None,
                        &format!("invalid JSON: {error}"),
                    );
                }
            }
        }
    }
    python_routes::resolve_inheritance(&mut schema);
    routes.sort_by(|a, b| {
        (&a.file, a.line, &a.method, &a.path).cmp(&(&b.file, b.line, &b.method, &b.path))
    });

    // 3. Client calls from Python and TS/JS/Svelte sources.
    let mut calls: Vec<ClientCall> = Vec::new();
    let mut client_files: BTreeSet<String> = BTreeSet::new();
    for (file, text) in &tree.texts {
        if has_extension(file, "py") {
            let parsed = python_client::parse_clients(text, file);
            if !parsed.calls.is_empty() || !parsed.opaque.is_empty() {
                client_files.insert(file.clone());
            }
            for opaque in parsed.opaque {
                report.summary.opaque_calls += 1;
                report.warn(
                    Violation::new("WARN", &opaque.kind, opaque.message)
                        .root_cause(root_cause::DYNAMIC_PATH)
                        .client(Location::client(
                            &opaque.file,
                            opaque.line,
                            Some(&opaque.caller),
                        ))
                        .evidence("call path could not be read statically; not adjudicated"),
                );
            }
            calls.extend(parsed.calls);
        } else if is_ts_like(file) {
            let parsed = ts::parse_clients(text, file);
            if !parsed.calls.is_empty() || !parsed.opaque.is_empty() {
                client_files.insert(file.clone());
            }
            for opaque in parsed.opaque {
                report.summary.opaque_calls += 1;
                report.warn(
                    Violation::new("WARN", &opaque.kind, opaque.message)
                        .root_cause(root_cause::DYNAMIC_PATH)
                        .client(Location::client(
                            &opaque.file,
                            opaque.line,
                            Some(&opaque.caller),
                        ))
                        .evidence("call path could not be read statically; not adjudicated"),
                );
            }
            calls.extend(parsed.calls);
        }
    }

    report.summary.client_files = client_files.len();
    report.summary.client_calls = calls.len();
    report.summary.route_files = route_files.len();
    report.summary.service_routes = routes.len();
    report.summary.schema_models = schema.models.len();

    if routes.is_empty() {
        report.note("no service routes were discovered in the scanned paths");
        report.complete = false;
    }
    if calls.is_empty() && report.summary.opaque_calls == 0 {
        report.note("no client calls were discovered in the scanned paths");
        report.complete = false;
    }

    run_checks(&mut report, &calls, &routes, &schema);
    report.finish();
    report
}

fn record_syntax_error(report: &mut Report, kind: &str, file: &str, line: u32, message: &str) {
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

fn record_parse_error(
    report: &mut Report,
    kind: &str,
    file: &str,
    line: Option<u32>,
    message: &str,
) {
    report.parse_error(kind, file, line, message);
    report.fail(
        Violation::new(
            "FAIL",
            "parse_error",
            format!("Could not parse {file}: {message}"),
        )
        .root_cause(root_cause::SYNTAX_ERROR)
        .server(Location::client(file, line.unwrap_or(1), None))
        .evidence(message),
    );
}

fn is_ts_like(file: &str) -> bool {
    [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte"]
        .iter()
        .any(|suffix| file.ends_with(suffix))
        && !file.ends_with(".d.ts")
}

fn is_openapi_candidate(file: &str, text: &str) -> bool {
    let lower = file.to_lowercase();
    let name_hint = lower.contains("openapi") || lower.contains("swagger");
    if !has_extension(file, "json") {
        return false;
    }
    name_hint || text.contains("\"openapi\"") || text.contains("\"swagger\"")
}

fn looks_like_routes(text: &str) -> bool {
    text.contains("APIRouter")
        || text.contains("add_api_route")
        || text.contains("@router")
        || text.contains("@app")
        || text.contains(".get(")
        || text.contains(".post(")
        || text.contains(".put(")
        || text.contains(".delete(")
        || text.contains(".patch(")
}

struct RouteMaps<'a> {
    routes: &'a [RouteDefinition],
    by_key: BTreeMap<(String, String), Vec<usize>>,
    by_path: BTreeMap<String, Vec<(String, usize)>>,
    request_models: BTreeMap<(String, String), String>,
    response_models: BTreeMap<(String, String), String>,
    required_query: BTreeMap<(String, String), Vec<String>>,
    status_codes: BTreeMap<(String, String), u16>,
    paths: Vec<String>,
}

impl<'a> RouteMaps<'a> {
    fn build(routes: &'a [RouteDefinition]) -> Self {
        let mut by_key: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut by_path: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
        let mut request_models = BTreeMap::new();
        let mut response_models = BTreeMap::new();
        let mut required_query = BTreeMap::new();
        let mut status_codes = BTreeMap::new();
        for (index, route) in routes.iter().enumerate() {
            let norm = paths::normalize_path(&route.path);
            let method = route.method.to_uppercase();
            let key = (norm.clone(), method.clone());
            by_key.entry(key.clone()).or_default().push(index);
            by_path
                .entry(norm)
                .or_default()
                .push((method.clone(), index));
            if let Some(model) = &route.request_model {
                request_models.insert(key.clone(), model.clone());
            }
            if let Some(model) = &route.response_model {
                response_models.insert(key.clone(), model.clone());
            }
            if !route.query_params.is_empty() {
                let required: Vec<String> = route
                    .query_params
                    .iter()
                    .filter(|param| param.required)
                    .map(|param| param.name.clone())
                    .collect();
                if !required.is_empty() {
                    required_query.insert(key.clone(), required);
                }
            }
            if route.status_code != 200 {
                status_codes.insert(key, route.status_code);
            }
        }
        let paths = by_path.keys().cloned().collect();
        Self {
            routes,
            by_key,
            by_path,
            request_models,
            response_models,
            required_query,
            status_codes,
            paths,
        }
    }

    fn route_indices(&self, key: &(String, String)) -> &[usize] {
        self.by_key.get(key).map_or(&[], Vec::as_slice)
    }

    fn route_location(&self, index: usize) -> Location {
        let route = &self.routes[index];
        Location::route(
            &route.file,
            route.line,
            {
                let method = route.method.to_uppercase();
                let path = &route.path;
                format!("{method} {path}")
            },
            route.handler.as_deref(),
        )
    }

    fn first_route_for_path(&self, normalized: &str) -> Option<usize> {
        self.by_path
            .get(normalized)
            .and_then(|entries| entries.first().map(|(_, index)| *index))
    }

    fn wildcard_match(&self, norm_client: &str) -> Option<String> {
        if !norm_client.contains("{param}") {
            return None;
        }
        let client_segs: Vec<&str> = norm_client.split('/').filter(|s| !s.is_empty()).collect();
        for route_key in self.by_path.keys() {
            let route_segs: Vec<&str> = route_key.split('/').filter(|s| !s.is_empty()).collect();
            if client_segs.len() != route_segs.len() {
                continue;
            }
            let matches = client_segs.iter().zip(&route_segs).all(|(client, route)| {
                client == route || *client == "{param}" || *route == "{param}"
            });
            if matches {
                return Some(route_key.clone());
            }
        }
        None
    }
}

fn resolve_model_name<'a>(schema: &'a ServiceSchema, raw: &str) -> Option<&'a str> {
    let mut name = raw.trim();
    loop {
        if let Some((key, _)) = schema.models.get_key_value(name) {
            return Some(key.as_str());
        }
        if let Some(inner) = name
            .strip_prefix("list[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            name = inner.trim();
        } else if let Some(inner) = name
            .strip_prefix("Optional[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            name = inner.trim();
        } else if let Some(inner) = name.strip_suffix(" | None") {
            name = inner.trim();
        } else if let Some(inner) = name.strip_prefix("None | ") {
            name = inner.trim();
        } else {
            break;
        }
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: one linear check pipeline mirroring the reference scanner.
fn run_checks(
    report: &mut Report,
    calls: &[ClientCall],
    routes: &[RouteDefinition],
    schema: &ServiceSchema,
) {
    let maps = RouteMaps::build(routes);
    // Pooled fallback response fields.
    let mut pooled_response_fields: BTreeSet<String> = BTreeSet::new();
    for model in schema.models.values() {
        if model.name.to_lowercase().contains("response") {
            for field in &model.fields {
                pooled_response_fields.insert(field.name.clone());
            }
        }
    }
    if pooled_response_fields.is_empty() {
        for model in schema.models.values() {
            for field in &model.fields {
                pooled_response_fields.insert(field.name.clone());
            }
        }
    }

    for call in calls {
        if call.path.starts_with("@wrapper/") {
            continue;
        }
        let method = call.method.to_uppercase();
        let base_norm = paths::normalize_path(&call.path);
        let client_location = Location::client(&call.file, call.line, Some(&call.caller));

        // Unattributable base URL is opaque: report WARN and do not adjudicate.
        if call.base_url_source == "unresolved" {
            report.summary.opaque_calls += 1;
            report.warn(
                Violation::new(
                    "WARN",
                    "route_path_unattributed",
                    format!(
                        "Client may call {method} {} but the base URL it is built from could not be read, so which service owns this route is UNKNOWN. Not adjudicated.",
                        call.path
                    ),
                )
                .root_cause(root_cause::DYNAMIC_PATH)
                .route_identity(&method, &base_norm)
                .client(client_location)
                .evidence(call.snippet.clone()),
            );
            continue;
        }

        // Route path + method.
        let mut matched_key: Option<String> = None;
        let mut matched_indices: Vec<usize> = Vec::new();
        if maps.by_path.contains_key(&base_norm) {
            matched_key = Some(base_norm.clone());
        } else if let Some(wild) = maps.wildcard_match(&base_norm) {
            matched_key = Some(wild);
        }

        let Some(norm_path) = matched_key.clone() else {
            if call.dynamic {
                report.summary.opaque_calls += 1;
                report.warn(
                    Violation::new(
                        "WARN",
                        "route_path_dynamic",
                        format!(
                            "Client may call {method} {} (dynamic path) but no exact route matched; not adjudicated",
                            call.path
                        ),
                    )
                    .root_cause(root_cause::DYNAMIC_PATH)
                    .route_identity(&method, &base_norm)
                    .client(client_location.clone())
                    .evidence(call.snippet.clone()),
                );
                continue;
            }
            let closest = paths::closest_route(&base_norm, &maps.paths);
            let closest_path = closest.as_ref().map(|(path, _)| path.as_str());
            let score = closest.as_ref().map_or(0.0, |(_, score)| *score);
            let cause = paths::classify_route_path(&base_norm, closest_path, score);
            let message = format!(
                "Client calls {method} {} but no matching route exists",
                call.path
            );
            let suggestion = paths::suggestion(cause, closest_path, &message);
            let server = closest_path
                .and_then(|path| maps.first_route_for_path(path))
                .map(|index| maps.route_location(index));
            let mut violation = Violation::new("FAIL", "route_path", message)
                .root_cause(cause)
                .route_identity(&method, &base_norm)
                .client(client_location)
                .closest(closest.map(|(path, _)| path))
                .suggestion(suggestion)
                .evidence(call.snippet.clone());
            if let Some(server) = server {
                violation = violation.server(server);
            }
            report.fail(violation);
            continue;
        };

        matched_indices.extend_from_slice(maps.route_indices(&(norm_path.clone(), method.clone())));
        if matched_indices.is_empty() {
            let available: Vec<String> = maps.by_path.get(&norm_path).map_or_default(|entries| {
                entries.iter().map(|(method, _)| method.clone()).collect()
            });
            let available_str = available.join(", ");
            let server = maps
                .first_route_for_path(&norm_path)
                .map(|index| maps.route_location(index));
            let message = format!(
                "Client uses {method} {} but service only defines [{available_str}] for {norm_path}",
                call.path
            );
            if call.method_source == "literal" {
                let mut violation = Violation::new("FAIL", "http_method", message.clone())
                    .root_cause(root_cause::WRONG_METHOD)
                    .route_identity(&method, &norm_path)
                    .client(client_location.clone())
                    .closest(Some(norm_path.clone()))
                    .suggestion(paths::suggestion(
                        root_cause::WRONG_METHOD,
                        Some(&norm_path),
                        &message,
                    ))
                    .evidence(call.snippet.clone());
                if let Some(server) = server {
                    violation = violation.server(server);
                }
                report.fail(violation);
            } else {
                let mut warning = Violation::new(
                    "WARN",
                    "http_method_inferred",
                    format!(
                        "Client may use {method} {} but that verb was INFERRED from the call shape, not read from the source; service defines [{available_str}]. Not adjudicated.",
                        call.path
                    ),
                )
                .root_cause(root_cause::DYNAMIC_PATH)
                .route_identity(&method, &norm_path)
                .client(client_location.clone())
                .closest(Some(norm_path.clone()))
                .evidence(call.snippet.clone());
                if let Some(server) = server {
                    warning = warning.server(server);
                }
                report.summary.opaque_calls += 1;
                report.warn(warning);
            }
            // A wrong method still lets request/query/status checks use the matched path when a
            // method-specific route exists? The reference keeps the normalized path; do the same.
        }

        let key = (norm_path.clone(), method.clone());
        let route_index = maps.route_indices(&key).first().copied();

        // Request fields.
        if let Some(model_name) = maps.request_models.get(&key)
            && !(call.payload_opaque && call.payload_model.is_none())
        {
            let sent_fields_opt: Option<BTreeSet<String>> =
                if let Some(payload_model) = &call.payload_model {
                    resolve_model_name(schema, payload_model)
                        .and_then(|resolved| schema.models.get(resolved))
                        .map(|pm| pm.fields.iter().map(|f| f.name.clone()).collect())
                } else {
                    Some(call.payload_fields.iter().cloned().collect())
                };
            if let Some(sent_fields) = sent_fields_opt
                && let Some(model) = resolve_model_name(schema, model_name)
                    .and_then(|resolved| schema.models.get(resolved))
            {
                for field in &model.fields {
                    if field.required && !sent_fields.contains(&field.name) {
                        let message = format!(
                            "Client does not send required field '{}' expected by {model_name}",
                            field.name
                        );
                        report.fail(
                            Violation::new("FAIL", "request_field", message.clone())
                                .root_cause(root_cause::MISSING_FIELD)
                                .route_identity(&method, &norm_path)
                                .client(client_location.clone())
                                .server(Location::model(&model.file, model.line, model_name))
                                .suggestion(paths::suggestion(
                                    root_cause::MISSING_FIELD,
                                    None,
                                    &message,
                                ))
                                .evidence(call.snippet.clone()),
                        );
                    }
                }
            }
        }

        // Response fields.
        if !call.response_reads.is_empty() {
            if let Some(model_name) = maps.response_models.get(&key) {
                if let Some(model) = resolve_model_name(schema, model_name)
                    .and_then(|resolved| schema.models.get(resolved))
                {
                    let model_fields: BTreeSet<&str> =
                        model.fields.iter().map(|f| f.name.as_str()).collect();
                    for field_name in &call.response_reads {
                        if !model_fields.contains(field_name.as_str()) {
                            report.fail(
                                Violation::new(
                                    "FAIL",
                                    "response_field",
                                    format!(
                                        "Client reads response field '{field_name}' but {model_name} does not define it"
                                    ),
                                )
                                .root_cause(root_cause::UNKNOWN_RESPONSE_FIELD)
                                .route_identity(&method, &norm_path)
                                .client(client_location.clone())
                                .server(Location::model(&model.file, model.line, model_name))
                                .suggestion(paths::suggestion(
                                    root_cause::UNKNOWN_RESPONSE_FIELD,
                                    None,
                                    "",
                                ))
                                .evidence(call.snippet.clone()),
                            );
                        }
                    }
                }
            } else {
                for field_name in &call.response_reads {
                    if !pooled_response_fields.contains(field_name) {
                        report.warn(
                            Violation::new(
                                "WARN",
                                "response_field",
                                format!(
                                    "Client reads response field '{field_name}' but no response model defines it"
                                ),
                            )
                            .root_cause(root_cause::UNKNOWN_RESPONSE_FIELD)
                            .route_identity(&method, &norm_path)
                            .client(client_location.clone())
                            .suggestion(paths::suggestion(
                                root_cause::UNKNOWN_RESPONSE_FIELD,
                                None,
                                "",
                            ))
                            .evidence(call.snippet.clone()),
                        );
                    }
                }
            }
        }

        // Query parameters.
        if let Some(required_params) = maps.required_query.get(&key)
            && !call.query_params_opaque
        {
            let sent: BTreeSet<&str> = call.query_params.iter().map(String::as_str).collect();
            for param_name in required_params {
                if !sent.contains(param_name.as_str()) {
                    let mut violation = Violation::new(
                        "FAIL",
                        "query_param",
                        format!(
                            "Client does not send required query parameter '{param_name}' for {method} {}",
                            call.path
                        ),
                    )
                    .root_cause(root_cause::MISSING_QUERY_PARAM)
                    .route_identity(&method, &norm_path)
                    .client(client_location.clone())
                    .suggestion(paths::suggestion(
                        root_cause::MISSING_QUERY_PARAM,
                        None,
                        "",
                    ))
                    .evidence(call.snippet.clone());
                    if let Some(index) = route_index {
                        violation = violation.server(maps.route_location(index));
                    }
                    report.fail(violation);
                }
            }
        }

        // Status code awareness.
        if let Some(status) = maps.status_codes.get(&key)
            && *status != 200
            && !matches!(*status, 201 | 202 | 204)
        {
            let mut violation = Violation::new(
                "WARN",
                "status_code",
                format!(
                    "Route {method} {} returns status {status}, not 200 — client should handle this",
                    call.path
                ),
            )
            .root_cause(root_cause::STATUS_CODE_MISMATCH)
            .route_identity(&method, &norm_path)
            .client(client_location.clone())
            .suggestion(paths::suggestion(
                root_cause::STATUS_CODE_MISMATCH,
                None,
                "",
            ))
            .evidence(call.snippet.clone());
            if let Some(index) = route_index {
                violation = violation.server(maps.route_location(index));
            }
            report.warn(violation);
        }
    }
}
