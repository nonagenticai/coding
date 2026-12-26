//! Catalog-generated MCP tools and bounded resources.
//!
//! Every action in `GET /api/actions` is exposed as an MCP tool with the same typed field
//! contract the web console renders, and every call is executed through the entry's own typed
//! request builder. Bounded read-only resources expose a job result, a workspace file, and the
//! workspace/project graph documents; nothing here reads the local filesystem (the stdio-only
//! local-filesystem tools live in `tools.rs`).

use serde_json::{Map, Value, json};

use super::error::AdapterError;
use super::filter::ToolFilter;
use super::tools::Context;
use crate::action_catalog::{self, ActionEntry, FieldDescriptor, FieldKind};

/// Prefix for every generated tool name.
pub(crate) const TOOL_PREFIX: &str = "coding_action_";

/// Largest serialized JSON text one `resources/read` response carries (256 KiB, matching the
/// codebase's other bounded text caps). Larger route responses are replaced by a valid JSON
/// summary with `truncated: true` instead of cutting the JSON mid-document.
pub(crate) const MAX_RESOURCE_BYTES: usize = 256 * 1024;
/// Longest raw JSON preview included in a truncated resource summary.
const RESOURCE_PREVIEW_BYTES: usize = 2 * 1024;

/// The MCP tool name for a catalog action id.
#[must_use]
pub(crate) fn tool_name(id: &str) -> String {
    format!("{TOOL_PREFIX}{}", id.replace('.', "_"))
}

/// Tool definitions for the catalog entries `filter` exposes.
#[must_use]
pub(crate) fn definitions(filter: &ToolFilter) -> Vec<Value> {
    action_catalog::catalog()
        .actions
        .iter()
        .filter(|entry| filter.includes_group(entry.group))
        .map(tool_definition)
        .collect()
}

fn tool_definition(entry: &ActionEntry) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for field in &entry.fields {
        properties.insert(field.name.to_owned(), field_schema(field));
        if field.required {
            required.push(Value::String(field.name.to_owned()));
        }
    }
    let mut schema = Map::new();
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        schema.insert("required".to_owned(), Value::Array(required));
    }
    schema.insert("additionalProperties".to_owned(), json!(false));
    let destructive = if entry.destructive {
        " Destructive: confirm the exact target and scope before calling."
    } else {
        ""
    };
    json!({
        "name": tool_name(&entry.id),
        "title": entry.title,
        "description": format!(
            "{}. Action id: {}. Execution target: {}.{}",
            entry.description,
            entry.id,
            entry.target.as_str(),
            destructive
        ),
        "inputSchema": Value::Object(schema)
    })
}

#[allow(clippy::too_many_lines)] // reason: one exhaustive schema arm per catalog field kind.
fn field_schema(field: &FieldDescriptor) -> Value {
    let mut schema = Map::new();
    schema.insert("title".to_owned(), json!(field.title));
    schema.insert("description".to_owned(), json!(field.description));
    match field.kind {
        FieldKind::String
        | FieldKind::Text
        | FieldKind::Path
        | FieldKind::Ref
        | FieldKind::Repo
        | FieldKind::File
        | FieldKind::Symbol
        | FieldKind::Snippet => {
            schema.insert("type".to_owned(), json!("string"));
            if let Some(limits) = &field.limits {
                if let Some(max_length) = limits.max_length {
                    schema.insert("maxLength".to_owned(), json!(max_length));
                }
                if let Some(pattern) = limits.pattern {
                    schema.insert("pattern".to_owned(), json!(pattern));
                }
            }
        }
        FieldKind::Enum => {
            schema.insert("type".to_owned(), json!("string"));
            schema.insert("enum".to_owned(), json!(field.enum_values));
        }
        FieldKind::Integer => {
            schema.insert("type".to_owned(), json!("integer"));
            if let Some(limits) = &field.limits {
                if let Some(min) = limits.min {
                    schema.insert("minimum".to_owned(), json!(min));
                }
                if let Some(max) = limits.max {
                    schema.insert("maximum".to_owned(), json!(max));
                }
            }
        }
        FieldKind::Boolean => {
            schema.insert("type".to_owned(), json!("boolean"));
        }
        FieldKind::List => {
            schema.insert("type".to_owned(), json!("array"));
            let items = match field.item_kind.unwrap_or(FieldKind::String) {
                FieldKind::Enum => json!({"type": "string", "enum": field.enum_values}),
                FieldKind::Integer => json!({"type": "integer"}),
                _ => json!({"type": "string"}),
            };
            schema.insert("items".to_owned(), items);
            if let Some(limits) = &field.limits {
                if let Some(min_items) = limits.min_items {
                    schema.insert("minItems".to_owned(), json!(min_items));
                }
                if let Some(max_items) = limits.max_items {
                    schema.insert("maxItems".to_owned(), json!(max_items));
                }
            }
        }
        FieldKind::TestCases => {
            schema.insert("type".to_owned(), json!("array"));
            schema.insert(
                "items".to_owned(),
                json!({
                    "type": "object",
                    "description": "Test case outcome {name, status (passed|failed|skipped), duration_ms?, message?}.",
                    "required": ["name", "status"],
                    "properties": {
                        "name": {"type": "string"},
                        "status": {"type": "string", "enum": ["passed", "failed", "skipped"]},
                        "duration_ms": {"type": "integer", "minimum": 0},
                        "message": {"type": "string"}
                    },
                    "additionalProperties": false
                }),
            );
            if let Some(limits) = &field.limits {
                if let Some(min_items) = limits.min_items {
                    schema.insert("minItems".to_owned(), json!(min_items));
                }
                if let Some(max_items) = limits.max_items {
                    schema.insert("maxItems".to_owned(), json!(max_items));
                }
            }
        }
        FieldKind::Edits => {
            schema.insert("type".to_owned(), json!("array"));
            schema.insert(
                "items".to_owned(),
                json!({
                    "type": "object",
                    "description": "Workspace edit op tagged by op: write, edit, patch, mkdir, delete, move or copy."
                }),
            );
        }
        FieldKind::NamedSources => {
            schema.insert("type".to_owned(), json!("array"));
            schema.insert(
                "items".to_owned(),
                json!({
                    "type": "object",
                    "description": "Named source {name, profile, source, root?}."
                }),
            );
        }
        FieldKind::Source => {
            schema.insert("type".to_owned(), json!("object"));
            schema.insert(
                "description".to_owned(),
                json!(format!(
                    "{} Source object tagged by kind: workspace {{id}}, upload {{id}}, git {{url, ref}}, or inline {{files}}.",
                    field.description
                )),
            );
        }
    }
    if let Some(default) = &field.default {
        schema.insert("default".to_owned(), default.clone());
    }
    Value::Object(schema)
}

/// Execute one catalog-generated tool through its typed request builder.
///
/// # Errors
///
/// [`AdapterError`] for an unknown tool, invalid arguments or an upstream API failure.
pub(crate) async fn call(ctx: &Context, name: &str, args: &Value) -> Result<Value, AdapterError> {
    let Some(entry) = action_catalog::catalog()
        .actions
        .into_iter()
        .find(|entry| tool_name(&entry.id) == name)
    else {
        return Err(AdapterError::unsupported(format!("unknown tool {name:?}")));
    };
    let map = args
        .as_object()
        .ok_or_else(|| AdapterError::invalid_argument("arguments must be a JSON object"))?;
    let request = entry
        .build_request(map)
        .map_err(|error| AdapterError::invalid_argument(error.to_string()))?;
    if request.method != "POST" {
        return Err(AdapterError::unsupported(format!(
            "action {} uses unsupported method {}",
            entry.id, request.method
        )));
    }
    let response = ctx.post(request.path, &request.body).await?;
    ctx.record_action_revision(request.path, &response).await?;
    Ok(response)
}

/// Resource templates exposed by the MCP server.
#[must_use]
pub(crate) fn resource_templates() -> Vec<Value> {
    vec![
        json!({
            "uriTemplate": "coding://jobs/{id}/result",
            "name": "job-result",
            "description": "Job status, timings and typed result JSON for a job id (bounded by the job API).",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "coding://workspaces/{workspace_id}/file/{+path}",
            "name": "workspace-file",
            "description": "One workspace file's text, bounded by the workspace read route; optional ?start_line=&end_line=.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "coding://workspaces/{workspace_id}/graph",
            "name": "workspace-graph",
            "description": "Deterministic code graph (coding.graph/1) for a workspace.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "coding://projects/{project_id}/graph",
            "name": "project-graph",
            "description": "Combined multi-repo graph for a project.",
            "mimeType": "application/json"
        }),
    ]
}

/// Read one bounded resource by URI.
///
/// # Errors
///
/// [`AdapterError`] for an unsupported URI, invalid arguments or an upstream API failure.
pub(crate) async fn read_resource(ctx: &Context, uri: &str) -> Result<Value, AdapterError> {
    let (path, body) = parse_resource(uri)?;
    let value = ctx.post(path, &body).await?;
    Ok(resource_contents(uri, &value))
}

fn resource_contents(uri: &str, value: &Value) -> Value {
    json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": resource_text(uri, value)
        }]
    })
}

fn truncate_preview(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn resource_text(uri: &str, value: &Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned());
    if text.len() <= MAX_RESOURCE_BYTES {
        return text;
    }
    let mut summary = Map::new();
    summary.insert("truncated".to_owned(), json!(true));
    summary.insert("uri".to_owned(), json!(truncate_preview(uri, 1024)));
    summary.insert("byte_limit".to_owned(), json!(MAX_RESOURCE_BYTES));
    summary.insert("original_bytes".to_owned(), json!(text.len()));
    if let Some(object) = value.as_object() {
        let keys: Vec<&str> = object
            .keys()
            .take(64)
            .map(|key| truncate_preview(key, 128))
            .collect();
        summary.insert("keys".to_owned(), json!(keys));
        summary.insert("key_count".to_owned(), json!(object.len()));
    }
    summary.insert(
        "preview".to_owned(),
        json!(truncate_preview(&text, RESOURCE_PREVIEW_BYTES)),
    );
    serde_json::to_string(&Value::Object(summary))
        .unwrap_or_else(|_| "{\"truncated\":true}".to_owned())
}

fn parse_resource(uri: &str) -> Result<(&'static str, Value), AdapterError> {
    if let Some(rest) = uri.strip_prefix("coding://jobs/")
        && let Some(id) = rest.strip_suffix("/result")
        && !id.is_empty()
    {
        return Ok(("/api/jobs/status", json!({ "id": id })));
    }
    if let Some(rest) = uri.strip_prefix("coding://projects/")
        && let Some(id) = rest.strip_suffix("/graph")
        && !id.is_empty()
    {
        return Ok(("/api/projects/graph", json!({ "id": id })));
    }
    if let Some(rest) = uri.strip_prefix("coding://workspaces/") {
        let Some((workspace_id, tail)) = rest.split_once('/') else {
            return Err(invalid_resource(uri));
        };
        if workspace_id.is_empty() {
            return Err(invalid_resource(uri));
        }
        if tail == "graph" {
            return Ok(("/api/workspaces/graph", json!({ "id": workspace_id })));
        }
        if let Some(file) = tail.strip_prefix("file/") {
            let (raw_path, query) = match file.split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (file, None),
            };
            if raw_path.is_empty() {
                return Err(invalid_resource(uri));
            }
            let path = percent_decode(raw_path)?;
            let mut body = Map::new();
            body.insert("id".to_owned(), json!(workspace_id));
            body.insert("path".to_owned(), json!(path));
            if let Some(query) = query {
                for pair in query.split('&') {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    match key {
                        "start_line" | "end_line" => {
                            let parsed = percent_decode(value)?
                                .parse::<u64>()
                                .map_err(|_| invalid_resource(uri))?;
                            body.insert(key.to_owned(), json!(parsed));
                        }
                        _ => return Err(invalid_resource(uri)),
                    }
                }
            }
            return Ok(("/api/workspaces/read", Value::Object(body)));
        }
    }
    Err(invalid_resource(uri))
}

fn invalid_resource(uri: &str) -> AdapterError {
    AdapterError::invalid_argument(format!(
        "unsupported resource {uri:?}; use coding://jobs/{{id}}/result, \
         coding://workspaces/{{workspace_id}}/file/{{path}}, \
         coding://workspaces/{{workspace_id}}/graph or coding://projects/{{project_id}}/graph"
    ))
}

fn percent_decode(raw: &str) -> Result<String, AdapterError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(AdapterError::invalid_argument("malformed percent escape"));
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| AdapterError::invalid_argument("malformed percent escape"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| AdapterError::invalid_argument("malformed percent escape"))?;
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AdapterError::invalid_argument("path is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_catalog::FieldKind;

    #[test]
    fn every_catalog_action_has_one_generated_tool_with_typed_schema() {
        let catalog = action_catalog::catalog();
        let tools = definitions(&ToolFilter::all());
        assert_eq!(tools.len(), catalog.actions.len());
        for entry in &catalog.actions {
            let name = tool_name(&entry.id);
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == json!(name))
                .unwrap_or_else(|| panic!("missing tool for {}", entry.id));
            let schema = &tool["inputSchema"];
            assert_eq!(schema["additionalProperties"], json!(false));
            let properties = schema["properties"].as_object().expect("properties object");
            for field in &entry.fields {
                assert!(
                    properties.contains_key(field.name),
                    "{} missing field {}",
                    entry.id,
                    field.name
                );
            }
            for field in &entry.fields {
                if field.kind == FieldKind::Enum {
                    assert!(
                        properties[field.name]["enum"].is_array(),
                        "{} field {} needs enum values",
                        entry.id,
                        field.name
                    );
                }
            }
        }
    }

    #[test]
    fn resources_parse_to_bounded_routes() {
        let (path, body) =
            parse_resource("coding://jobs/123e4567-e89b-12d3-a456-426614174000/result").unwrap();
        assert_eq!(path, "/api/jobs/status");
        assert_eq!(body["id"], "123e4567-e89b-12d3-a456-426614174000");
        let (path, body) = parse_resource("coding://workspaces/ws-1/graph").unwrap();
        assert_eq!(path, "/api/workspaces/graph");
        assert_eq!(body["id"], "ws-1");
        let (path, body) = parse_resource(
            "coding://workspaces/ws-1/file/src/my%20file.rs?start_line=1&end_line=20",
        )
        .unwrap();
        assert_eq!(path, "/api/workspaces/read");
        assert_eq!(body["path"], "src/my file.rs");
        assert_eq!(body["start_line"], 1);
        assert_eq!(body["end_line"], 20);
        let (path, body) = parse_resource("coding://projects/p-1/graph").unwrap();
        assert_eq!(path, "/api/projects/graph");
        assert_eq!(body["id"], "p-1");
        assert!(parse_resource("coding://secrets/x").is_err());
        assert!(parse_resource("coding://workspaces/ws-1/file/").is_err());
    }

    #[test]
    fn large_resource_reads_return_a_truncated_valid_json_summary() {
        let small = json!({"status": "succeeded", "result": {"tests": [1, 2, 3]}});
        let contents = resource_contents("coding://jobs/j-1/result", &small);
        let text = contents["contents"][0]["text"]
            .as_str()
            .expect("resource text");
        assert_eq!(
            text.len(),
            serde_json::to_string(&small).expect("small json").len()
        );
        assert_eq!(
            serde_json::from_str::<Value>(text).expect("small text is JSON"),
            small
        );
        assert!(contents["contents"][0].get("truncated").is_none());

        // 256 KiB + characters whose UTF-8 encoding exceeds the byte cap.
        let repeated = "é".repeat(MAX_RESOURCE_BYTES);
        let large = json!({
            "data": repeated,
            "nested": {"items": [1, 2, 3]}
        });
        let contents = resource_contents("coding://jobs/j-2/result", &large);
        let text = contents["contents"][0]["text"]
            .as_str()
            .expect("resource text");
        let len = text.len();
        assert!(
            len <= MAX_RESOURCE_BYTES,
            "truncated summary must stay within the cap, got {len} bytes"
        );
        let summary: Value = serde_json::from_str(text).expect("truncated summary is valid JSON");
        assert_eq!(summary["truncated"], json!(true));
        assert_eq!(summary["uri"], json!("coding://jobs/j-2/result"));
        assert_eq!(summary["byte_limit"], json!(MAX_RESOURCE_BYTES));
        assert!(
            summary["original_bytes"]
                .as_u64()
                .expect("original_bytes is a number")
                > u64::try_from(MAX_RESOURCE_BYTES).expect("cap fits u64")
        );
        assert_eq!(summary["key_count"], json!(2));
        assert_eq!(summary["keys"], json!(["data", "nested"]));
        let preview = summary["preview"].as_str().expect("preview");
        assert!(preview.starts_with("{\"data\":\""));
        assert!(
            !preview.contains('\u{fffd}'),
            "preview must not split UTF-8"
        );
    }
}
