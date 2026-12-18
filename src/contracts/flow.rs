//! The `flow` contract mode: cross-service data-flow field compatibility.
//!
//! Declarations live in a committed JSON file in the scanned tree (`contracts/flow.json`,
//! `.contracts/flow.json`, `contracts/flows.json`, `.contracts/flows.json`,
//! `flow_contracts.json`, or any JSON document with a `flows` array). Each flow names a
//! producer and consumer service directory and the model edges to compare. Semantic checks are
//! translated from the reference `src/checks/flow_check.py` and `src/flow/registry.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::contracts::openapi;
use crate::contracts::paths::root_cause;
use crate::contracts::python_client;
use crate::contracts::python_routes;
use crate::contracts::report::{FlowOutcome, Location, Report, Violation};
use crate::contracts::scan::LoadedTree;
use crate::contracts::types::{ModelField, PydanticModel, ServiceSchema, has_extension};

/// Run the `flow` mode over the loaded source tree.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one linear flow declaration and edge check pipeline.
pub fn run(tree: &LoadedTree) -> Report {
    let mut report = Report::new("flow");
    report.summary.files_scanned = tree.texts.len();
    report.summary.files_skipped = tree.skipped;
    if !tree.complete {
        report.complete = false;
        report.note(tree.incomplete_reason());
    }

    let config_files = discover_flow_configs(tree);
    if config_files.is_empty() {
        report.note(
            "no flow declaration found (expected contracts/flow.json or a JSON file with a \
             `flows` array)",
        );
        report.complete = false;
        report.finish();
        return report;
    }

    let mut contracts: Vec<FlowContractConfig> = Vec::new();
    for file in &config_files {
        let Some(text) = tree.texts.get(file) else {
            continue;
        };
        match parse_flow_config(text) {
            Ok(mut parsed) => contracts.append(&mut parsed),
            Err(message) => {
                report.parse_error("flow_config", file, None, &message);
                report.fail(
                    Violation::new(
                        "FAIL",
                        "parse_error",
                        format!("Could not parse flow declaration {file}: {message}"),
                    )
                    .root_cause(root_cause::SYNTAX_ERROR)
                    .server(Location::client(file, 1, None))
                    .evidence(message),
                );
            }
        }
    }

    // Schema caches keyed by resolved directory prefix.
    let mut schema_cache: BTreeMap<String, (ServiceSchema, usize)> = BTreeMap::new();
    for contract in &contracts {
        let flow_name = contract.name.clone().unwrap_or_else(|| {
            let index = report.flows.len() + 1;
            format!("flow {index}")
        });
        let producer_label = contract
            .producer_service
            .clone()
            .or_else(|| contract.producer_files.first().cloned())
            .unwrap_or_default();
        let consumer_label = contract
            .consumer_service
            .clone()
            .or_else(|| contract.consumer_files.first().cloned())
            .unwrap_or_default();
        let violations_before = report.violations.len() + report.warnings.len();

        let producer = load_service_schema(
            tree,
            contract.producer_service.as_deref(),
            &contract.producer_files,
            &mut schema_cache,
            &mut report,
        );
        let consumer = load_service_schema(
            tree,
            contract.consumer_service.as_deref(),
            &contract.consumer_files,
            &mut schema_cache,
            &mut report,
        );
        let (Some(producer), Some(consumer)) = (producer, consumer) else {
            report.warn(
                Violation::new(
                    "WARN",
                    "flow",
                    format!("[{flow_name}] producer or consumer schema could not be loaded"),
                )
                .root_cause("flow_missing_service")
                .evidence(format!(
                    "producer={producer_label} consumer={consumer_label}"
                )),
            );
            report.complete = false;
            report.summary.flows += 1;
            report.flows.push(FlowOutcome {
                name: flow_name,
                producer: producer_label,
                consumer: consumer_label,
                edges: contract.edges.len(),
                findings: report.violations.len() + report.warnings.len() - violations_before,
            });
            continue;
        };

        for edge in &contract.edges {
            report.summary.edges += 1;
            check_edge(&mut report, &flow_name, edge, &producer, &consumer);
        }
        report.summary.flows += 1;
        report.flows.push(FlowOutcome {
            name: flow_name,
            producer: producer_label,
            consumer: consumer_label,
            edges: contract.edges.len(),
            findings: report.violations.len() + report.warnings.len() - violations_before,
        });
    }
    if contracts.is_empty() {
        report.note("flow declaration contained no flows");
        report.complete = false;
    }
    report.finish();
    report
}

fn discover_flow_configs(tree: &LoadedTree) -> Vec<String> {
    let preferred = [
        "contracts/flow.json",
        ".contracts/flow.json",
        "contracts/flows.json",
        ".contracts/flows.json",
        "flow_contracts.json",
        "contracts/flow_contracts.json",
        "flow.json",
        "flows.json",
    ];
    let mut found: Vec<String> = Vec::new();
    for candidate in preferred {
        if tree.texts.contains_key(candidate) {
            found.push(candidate.to_owned());
        }
    }
    for (file, text) in &tree.texts {
        if !has_extension(file, "json") || found.iter().any(|existing| existing == file) {
            continue;
        }
        let lower = file.to_lowercase();
        if lower.contains("flow") && text.contains("\"flows\"") && is_flow_declaration(text) {
            found.push(file.clone());
        }
    }
    found
}

fn is_flow_declaration(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|value| {
            if value.is_array() {
                Some(true)
            } else {
                value.get("flows").map(Value::is_array)
            }
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone)]
struct FlowEdgeConfig {
    producer_model: String,
    consumer_model: String,
    label: String,
    forwarded_fields: Option<Vec<String>>,
    field_map: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct FlowContractConfig {
    name: Option<String>,
    producer_service: Option<String>,
    consumer_service: Option<String>,
    producer_files: Vec<String>,
    consumer_files: Vec<String>,
    edges: Vec<FlowEdgeConfig>,
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value.and_then(Value::as_array).map_or_default(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

fn parse_flow_config(text: &str) -> Result<Vec<FlowContractConfig>, String> {
    let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let entries: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(object) => object
            .get("flows")
            .and_then(Value::as_array)
            .ok_or_else(|| "expected a `flows` array".to_owned())?
            .iter()
            .collect(),
        _ => return Err("expected a JSON object with `flows` or an array".to_owned()),
    };
    let mut contracts = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let Some(object) = entry.as_object() else {
            return Err(format!("flow #{index} is not an object"));
        };
        let edges_values = object
            .get("edges")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("flow #{index} has no `edges` array"))?;
        let mut edges = Vec::new();
        for (edge_index, edge_value) in edges_values.iter().enumerate() {
            let Some(edge_obj) = edge_value.as_object() else {
                return Err(format!("flow #{index} edge #{edge_index} is not an object"));
            };
            let producer_model = edge_obj
                .get("producer_model")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("flow #{index} edge #{edge_index} missing producer_model"))?
                .to_owned();
            let consumer_model = edge_obj
                .get("consumer_model")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("flow #{index} edge #{edge_index} missing consumer_model"))?
                .to_owned();
            let label = edge_obj.get("label").and_then(Value::as_str).map_or_else(
                || format!("{producer_model} -> {consumer_model}"),
                str::to_owned,
            );
            let forwarded_fields = edge_obj
                .get("forwarded_fields")
                .and_then(Value::as_array)
                .map(|items| string_list(Some(&Value::Array(items.clone()))));
            let field_map = edge_obj
                .get("field_map")
                .and_then(Value::as_object)
                .map_or_default(|map| {
                    map.iter()
                        .filter_map(|(key, value)| {
                            value.as_str().map(|value| (key.clone(), value.to_owned()))
                        })
                        .collect()
                });
            edges.push(FlowEdgeConfig {
                producer_model,
                consumer_model,
                label,
                forwarded_fields,
                field_map,
            });
        }
        contracts.push(FlowContractConfig {
            name: object
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            producer_service: object
                .get("producer_service")
                .and_then(Value::as_str)
                .map(str::to_owned),
            consumer_service: object
                .get("consumer_service")
                .and_then(Value::as_str)
                .map(str::to_owned),
            producer_files: string_list(object.get("producer_files")),
            consumer_files: string_list(object.get("consumer_files")),
            edges,
        });
    }
    Ok(contracts)
}

fn resolve_service_prefix(tree: &LoadedTree, service: &str) -> String {
    let trimmed = service.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return String::new();
    }
    let prefix = format!("{trimmed}/");
    if tree.texts.keys().any(|file| file.starts_with(&prefix)) {
        return prefix;
    }
    // Fallback: find a directory component with this name anywhere in the tree.
    let mut matches: BTreeSet<String> = BTreeSet::new();
    for file in tree.texts.keys() {
        let parts: Vec<&str> = file.split('/').collect();
        if parts.len() > 1 {
            for (index, part) in parts.iter().enumerate().take(parts.len() - 1) {
                if *part == trimmed {
                    matches.insert(parts[..=index].join("/") + "/");
                    break;
                }
            }
        }
    }
    matches.into_iter().next().unwrap_or(prefix)
}

fn select_schema_files(tree: &LoadedTree, prefix: &str, explicit: &[String]) -> Vec<String> {
    if !explicit.is_empty() {
        let mut files = Vec::new();
        for entry in explicit {
            let entry = entry.trim_matches('/');
            if tree.texts.contains_key(entry) {
                files.push(entry.to_owned());
                continue;
            }
            let dir = format!("{entry}/");
            for file in tree.texts.keys() {
                if file.starts_with(&dir)
                    && (has_extension(file, "py") || has_extension(file, "json"))
                {
                    files.push(file.clone());
                }
            }
        }
        files.sort();
        files.dedup();
        return files;
    }
    let mut files: BTreeSet<String> = BTreeSet::new();
    for dir in [
        "src/schemas/",
        "src/api/schemas/",
        "src/models/",
        "models/",
        "schemas/",
    ] {
        let full = format!("{prefix}{dir}");
        for file in tree.texts.keys() {
            if file.starts_with(&full)
                && has_extension(file, "py")
                && !file.ends_with("__init__.py")
            {
                files.insert(file.clone());
            }
        }
    }
    let api_dir = format!("{prefix}src/api/");
    for file in tree.texts.keys() {
        if file.starts_with(&api_dir)
            && has_extension(file, "py")
            && !file.ends_with("__init__.py")
            && !file[api_dir.len()..].contains('/')
        {
            files.insert(file.clone());
        }
    }
    for candidate in [
        format!("{prefix}src/api/schemas.py"),
        format!("{prefix}src/schemas.py"),
    ] {
        if tree.texts.contains_key(&candidate) {
            files.insert(candidate);
        }
    }
    // OpenAPI specs also carry schema models.
    for file in tree.texts.keys() {
        if file.starts_with(prefix) && has_extension(file, "json") {
            let lower = file.to_lowercase();
            if (lower.contains("openapi") || lower.contains("swagger"))
                && tree.texts.get(file).is_some_and(|text| {
                    text.contains("\"openapi\"") || text.contains("\"swagger\"")
                })
            {
                files.insert(file.clone());
            }
        }
    }
    if files.is_empty() {
        // Generic layout: parse every Python file under the service whose name suggests schemas.
        for file in tree.texts.keys() {
            if file.starts_with(prefix)
                && has_extension(file, "py")
                && !file.ends_with("__init__.py")
                && (file.contains("schema") || file.contains("model"))
            {
                files.insert(file.clone());
            }
        }
    }
    if files.is_empty() && prefix.is_empty() {
        for file in tree.texts.keys() {
            if has_extension(file, "py") && !file.ends_with("__init__.py") {
                files.insert(file.clone());
            }
        }
    }
    files.into_iter().collect()
}

fn load_service_schema(
    tree: &LoadedTree,
    service: Option<&str>,
    explicit_files: &[String],
    cache: &mut BTreeMap<String, (ServiceSchema, usize)>,
    report: &mut Report,
) -> Option<ServiceSchema> {
    let prefix = service.map_or_else(String::new, |svc| resolve_service_prefix(tree, svc));
    let explicit = explicit_files.join(",");
    let cache_key = format!("{prefix}|{explicit}");
    if let Some((schema, _)) = cache.get(&cache_key) {
        return Some(schema.clone());
    }
    let files = select_schema_files(tree, &prefix, explicit_files);
    if files.is_empty() {
        return None;
    }
    let mut schema = ServiceSchema::default();
    let mut loaded_any = false;
    for file in &files {
        let Some(text) = tree.texts.get(file) else {
            continue;
        };
        if has_extension(file, "py") {
            if let Some((line, message)) = python_client::syntax_error(text) {
                report.parse_error("python", file, Some(line), &message);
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
                continue;
            }
            let parsed = python_routes::parse_schemas(text, file);
            schema.merge(parsed);
            loaded_any = true;
        } else if has_extension(file, "json")
            && let Ok(value) = serde_json::from_str::<Value>(text)
            && openapi::is_openapi(&value)
            && let Ok((_, parsed)) = openapi::parse_openapi(&value, file)
        {
            schema.merge(parsed);
            loaded_any = true;
        }
    }
    if !loaded_any {
        return None;
    }
    python_routes::resolve_inheritance(&mut schema);
    let count = files.len();
    cache.insert(cache_key, (schema.clone(), count));
    Some(schema)
}

fn looks_like_enum(annotation: &str) -> bool {
    if annotation.is_empty() || !annotation.starts_with(|c: char| c.is_uppercase()) {
        return false;
    }
    ["Type", "Status", "Kind", "Enum"]
        .iter()
        .any(|suffix| annotation.ends_with(suffix))
}

fn looks_like_model_name(annotation: &str) -> bool {
    annotation.starts_with(|c: char| c.is_uppercase())
        && !matches!(annotation, "Optional" | "None" | "Any")
}

/// Type compatibility translated from `_types_compatible`.
fn types_compatible(producer: &str, consumer: &str) -> (bool, String) {
    let p = producer.trim();
    let c = consumer.trim();
    if p == c {
        return (true, String::new());
    }
    if c == "str" && looks_like_enum(p) {
        return (
            true,
            format!("enum '{p}' serializes as str but loses type safety"),
        );
    }
    if c.starts_with("list[") && !p.starts_with("list[") {
        return (false, format!("'{p}' cannot be coerced to '{c}'"));
    }
    if c == "dict" && looks_like_model_name(p) {
        return (true, format!("typed model '{p}' passed as untyped dict"));
    }
    if c.starts_with("list[dict]")
        && p.starts_with("list[")
        && p.len() > 6
        && looks_like_model_name(&p[5..p.len() - 1])
    {
        return (true, format!("typed list '{p}' passed as list[dict]"));
    }
    if p.starts_with("list[") && c.starts_with("list[") && p.len() > 6 && c.len() > 6 {
        return types_compatible(&p[5..p.len() - 1], &c[5..c.len() - 1]);
    }
    if c.contains(" | None") {
        let bare_c = c.replace(" | None", "");
        return types_compatible(p, bare_c.trim());
    }
    if let Some(inner) = c
        .strip_prefix("Optional[")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return types_compatible(p, inner);
    }
    if p.contains(" | None") {
        let bare_p = p.replace(" | None", "");
        return types_compatible(bare_p.trim(), c);
    }
    if let Some(inner) = p
        .strip_prefix("Optional[")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return types_compatible(inner, c);
    }
    if looks_like_model_name(p) && looks_like_model_name(c) && p != c {
        return (false, format!("different model types: '{p}' vs '{c}'"));
    }
    (false, format!("type '{p}' is not compatible with '{c}'"))
}

fn model_location(model: &PydanticModel) -> Location {
    Location::model(&model.file, model.line, &model.name)
}

#[allow(clippy::too_many_lines)] // reason: one edge comparison with all field and type checks.
fn check_edge(
    report: &mut Report,
    flow_name: &str,
    edge: &FlowEdgeConfig,
    producer: &ServiceSchema,
    consumer: &ServiceSchema,
) {
    let label = if edge.label.is_empty() {
        flow_name
    } else {
        &edge.label
    };
    let producer_model = producer.models.get(&edge.producer_model);
    let consumer_model = consumer.models.get(&edge.consumer_model);
    let (producer_model, consumer_model) = match (producer_model, consumer_model) {
        (Some(producer_model), Some(consumer_model)) => (producer_model, consumer_model),
        (None, _) => {
            report.warn(
                Violation::new("WARN", "flow", {
                    let model = &edge.producer_model;
                    format!("[{label}] Model '{model}' not found in schema")
                })
                .root_cause("flow_model_missing")
                .evidence({
                    let value = &edge.producer_model;
                    format!("producer={value}")
                }),
            );
            return;
        }
        (_, None) => {
            report.warn(
                Violation::new("WARN", "flow", {
                    let model = &edge.consumer_model;
                    format!("[{label}] Model '{model}' not found in schema")
                })
                .root_cause("flow_model_missing")
                .evidence({
                    let value = &edge.consumer_model;
                    format!("consumer={value}")
                }),
            );
            return;
        }
    };
    let producer_fields: BTreeMap<&str, &ModelField> = producer_model
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field))
        .collect();
    let consumer_fields: BTreeMap<&str, &ModelField> = consumer_model
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field))
        .collect();
    let producer_loc = model_location(producer_model);
    let consumer_loc = model_location(consumer_model);

    for (name, consumer_field) in &consumer_fields {
        if let Some(forwarded) = &edge.forwarded_fields
            && !forwarded.iter().any(|field| field.as_str() == *name)
        {
            continue;
        }
        let producer_name = edge.field_map.get(*name).map_or(*name, String::as_str);
        let Some(producer_field) = producer_fields.get(producer_name) else {
            let severity = if consumer_field.required {
                "FAIL"
            } else {
                "WARN"
            };
            let message = format!(
                "[{label}] {} field '{name}' in {} has no equivalent in {}",
                if consumer_field.required {
                    "Required"
                } else {
                    "Optional"
                },
                edge.consumer_model,
                edge.producer_model
            );
            let violation = Violation::new(severity, "flow", message)
                .root_cause(root_cause::FLOW_FIELD_MISSING)
                .client(producer_loc.clone())
                .server(consumer_loc.clone())
                .suggestion(format!(
                    "Add '{name}' to {} or make it optional in {}",
                    edge.producer_model, edge.consumer_model
                ))
                .evidence(label.to_owned());
            if severity == "FAIL" {
                report.fail(violation);
            } else {
                report.warn(violation);
            }
            continue;
        };
        let (compatible, reason) = types_compatible(
            &producer_field.type_annotation,
            &consumer_field.type_annotation,
        );
        if !compatible {
            report.fail(
                Violation::new(
                    "FAIL",
                    "flow_type",
                    format!(
                        "[{label}] Field '{name}': producer has '{}' but consumer expects '{}' -- {reason}",
                        producer_field.type_annotation, consumer_field.type_annotation
                    ),
                )
                .root_cause(root_cause::FLOW_TYPE_MISMATCH)
                .client(producer_loc.clone())
                .server(consumer_loc.clone())
                .suggestion(format!("Reconcile type of '{name}' between models"))
                .evidence(label.to_owned()),
            );
        } else if !reason.is_empty() {
            report.warn(
                Violation::new(
                    "WARN",
                    "flow_type",
                    format!(
                        "[{label}] Field '{name}': producer has '{}', consumer expects '{}' -- {reason}",
                        producer_field.type_annotation, consumer_field.type_annotation
                    ),
                )
                .root_cause(root_cause::FLOW_TYPE_MISMATCH)
                .client(producer_loc.clone())
                .server(consumer_loc.clone())
                .evidence(label.to_owned()),
            );
        }
    }
}
