//! `OpenAPI` 3.x JSON parsing into the same route/schema types as the Python parsers.
//!
//! Translates `src/parsers/openapi_parser.py`.

use serde_json::Value;

use crate::contracts::types::{
    ModelField, PydanticModel, QueryParam, RouteDefinition, ServiceSchema,
};

const HTTP_METHODS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "trace",
];

/// Whether a parsed JSON document looks like an `OpenAPI` spec.
#[must_use]
pub fn is_openapi(value: &Value) -> bool {
    value.get("paths").is_some_and(Value::is_object)
        && (value.get("openapi").is_some_and(Value::is_string)
            || value.get("swagger").is_some_and(Value::is_string))
}

/// Parse an `OpenAPI` 3.x JSON value into routes and schema models.
///
/// # Errors
///
/// A message when the document has no object `paths`/`components` shape.
pub fn parse_openapi(
    spec: &Value,
    file: &str,
) -> Result<(Vec<RouteDefinition>, ServiceSchema), String> {
    let Some(root) = spec.as_object() else {
        return Err("openapi document is not a JSON object".to_owned());
    };
    let schemas = parse_schemas(spec, file);
    let routes = parse_routes(root, file);
    Ok((routes, schemas))
}

fn resolve_ref<'a>(spec: &'a Value, reference: &str) -> &'a Value {
    let path = reference.trim_start_matches("#/");
    let mut node = spec;
    for part in path.split('/') {
        let Some(next) = node.get(part) else {
            return &Value::Null;
        };
        node = next;
    }
    node
}

fn type_to_python(prop: &Value, depth: usize) -> String {
    if depth > 8 {
        return "Any".to_owned();
    }
    if let Some(reference) = prop.get("$ref").and_then(Value::as_str) {
        return reference.rsplit('/').next().unwrap_or(reference).to_owned();
    }
    if let Some(all_of) = prop.get("allOf").and_then(Value::as_array) {
        for sub in all_of.iter().rev() {
            if let Some(reference) = sub.get("$ref").and_then(Value::as_str) {
                return reference.rsplit('/').next().unwrap_or(reference).to_owned();
            }
        }
        return "dict".to_owned();
    }
    let variants = prop
        .get("anyOf")
        .or_else(|| prop.get("oneOf"))
        .and_then(Value::as_array);
    if let Some(variants) = variants {
        let mut types: Vec<String> = variants
            .iter()
            .map(|variant| {
                if variant.get("type").and_then(Value::as_str) == Some("null") {
                    "None".to_owned()
                } else {
                    type_to_python(variant, depth + 1)
                }
            })
            .collect();
        if types.len() == 1 {
            return types.pop().unwrap_or_else(|| "Any".to_owned());
        }
        return types.join(" | ");
    }
    let oa_type = prop.get("type").and_then(Value::as_str).unwrap_or("object");
    match oa_type {
        "array" => {
            let inner = prop.get("items").map_or_else(
                || "Any".to_owned(),
                |items| type_to_python(items, depth + 1),
            );
            format!("list[{inner}]")
        }
        _ => match oa_type {
            "string" => "str",
            "integer" => "int",
            "number" => "float",
            "boolean" => "bool",
            "array" => "list",
            "object" => "dict",
            _ => "Any",
        }
        .to_owned(),
    }
}

fn parse_schemas(spec: &Value, file: &str) -> ServiceSchema {
    let mut schema = ServiceSchema::default();
    let Some(raw_schemas) = spec
        .get("components")
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
    else {
        return schema;
    };
    for (name, raw) in raw_schemas {
        let model = schema_to_model(name, raw, spec, file);
        schema.models.insert(name.clone(), model);
    }
    schema
}

fn schema_to_model(name: &str, raw: &Value, spec: &Value, file: &str) -> PydanticModel {
    let mut bases = Vec::new();
    let mut props: Vec<(String, Value)> = Vec::new();
    let mut required_names: Vec<String> = Vec::new();
    if let Some(all_of) = raw.get("allOf").and_then(Value::as_array) {
        let mut merged = serde_json::Map::new();
        for sub in all_of {
            if let Some(reference) = sub.get("$ref").and_then(Value::as_str) {
                let ref_name = reference.rsplit('/').next().unwrap_or(reference).to_owned();
                bases.push(ref_name);
                let resolved = resolve_ref(spec, reference);
                if let Some(sub_props) = resolved.get("properties").and_then(Value::as_object) {
                    for (key, value) in sub_props {
                        merged.insert(key.clone(), value.clone());
                    }
                }
                if let Some(sub_required) = resolved.get("required").and_then(Value::as_array) {
                    required_names.extend(
                        sub_required
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned),
                    );
                }
            } else {
                if let Some(sub_props) = sub.get("properties").and_then(Value::as_object) {
                    for (key, value) in sub_props {
                        merged.insert(key.clone(), value.clone());
                    }
                }
                if let Some(sub_required) = sub.get("required").and_then(Value::as_array) {
                    required_names.extend(
                        sub_required
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned),
                    );
                }
            }
        }
        props = merged.into_iter().collect();
    } else {
        if let Some(raw_props) = raw.get("properties").and_then(Value::as_object) {
            props = raw_props
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
        }
        if let Some(raw_required) = raw.get("required").and_then(Value::as_array) {
            required_names = raw_required
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
    }
    let fields = props
        .into_iter()
        .map(|(field_name, field_schema)| {
            let mut type_str = type_to_python(&field_schema, 0);
            let required = required_names.contains(&field_name);
            if !required && !type_str.contains("None") {
                type_str = format!("{type_str} | None");
            }
            let default = field_schema
                .get("default")
                .map(std::string::ToString::to_string);
            ModelField {
                name: field_name,
                type_annotation: type_str,
                required,
                default,
            }
        })
        .collect();
    let enum_values = raw
        .get("enum")
        .and_then(Value::as_array)
        .map_or_default(|values| values.iter().map(Value::to_string).collect());
    PydanticModel {
        name: name.to_owned(),
        bases,
        fields,
        has_model_validator: false,
        enum_values,
        file: file.to_owned(),
        line: 0,
    }
}

fn parse_routes(root: &serde_json::Map<String, Value>, file: &str) -> Vec<RouteDefinition> {
    let mut routes = Vec::new();
    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        return routes;
    };
    for (path, item) in paths {
        let Some(item_obj) = item.as_object() else {
            continue;
        };
        for (method, operation) in item_obj {
            let method_lower = method.to_lowercase();
            if !HTTP_METHODS.contains(&method_lower.as_str()) {
                continue;
            }
            let Some(operation_obj) = operation.as_object() else {
                continue;
            };
            let operation_value = Value::Object(operation_obj.clone());
            let route = operation_to_route(path, &method.to_uppercase(), &operation_value, file);
            routes.push(route);
        }
    }
    routes
}

fn schema_ref_name(schema: &Value) -> Option<String> {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return Some(reference.rsplit('/').next().unwrap_or(reference).to_owned());
    }
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            if let Some(reference) = sub.get("$ref").and_then(Value::as_str) {
                return Some(reference.rsplit('/').next().unwrap_or(reference).to_owned());
            }
        }
    }
    None
}

fn operation_to_route(path: &str, method: &str, operation: &Value, file: &str) -> RouteDefinition {
    let request_model = operation
        .get("requestBody")
        .and_then(|body| body.get("content"))
        .and_then(|content| content.get("application/json"))
        .and_then(|json| json.get("schema"))
        .and_then(schema_ref_name);
    let mut response_model = None;
    for code in ["200", "201", "202"] {
        if let Some(schema) = operation
            .get("responses")
            .and_then(|responses| responses.get(code))
            .and_then(|response| response.get("content"))
            .and_then(|content| content.get("application/json"))
            .and_then(|json| json.get("schema"))
            && let Some(name) = schema_ref_name(schema)
        {
            response_model = Some(name);
            break;
        }
    }
    let mut query_params = Vec::new();
    if let Some(parameters) = operation.get("parameters").and_then(Value::as_array) {
        for parameter in parameters {
            if parameter.get("in").and_then(Value::as_str) != Some("query") {
                continue;
            }
            let Some(name) = parameter.get("name").and_then(Value::as_str) else {
                continue;
            };
            let required = parameter
                .get("required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let schema_type = parameter
                .get("schema")
                .and_then(|schema| schema.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("string");
            let type_annotation = match schema_type {
                "integer" => "int",
                "number" => "float",
                "boolean" => "bool",
                _ => "str",
            };
            query_params.push(QueryParam {
                name: name.to_owned(),
                required,
                type_annotation: type_annotation.to_owned(),
            });
        }
    }
    let mut status_code = 200u16;
    if let Some(responses) = operation.get("responses").and_then(Value::as_object) {
        let mut candidates: Vec<u16> = responses
            .keys()
            .filter_map(|key| key.parse::<u16>().ok())
            .filter(|code| (200..300).contains(code))
            .collect();
        candidates.sort_unstable();
        if let Some(first) = candidates.first() {
            status_code = *first;
        }
    }
    let handler = operation
        .get("operationId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    RouteDefinition {
        method: method.to_owned(),
        path: path.to_owned(),
        request_model,
        response_model,
        query_params,
        status_code,
        file: file.to_owned(),
        line: 0,
        handler,
    }
}
