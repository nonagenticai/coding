//! Field validation and typed request builders shared by every catalog group.

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::action_catalog::{ActionEntry, FieldDescriptor, FieldKind, FieldLimits};
use crate::domain::{JobInput, JobKind, JobOptions, Profile, Source};

/// A stable HTTP endpoint an action builder produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Endpoint {
    /// HTTP method.
    pub method: &'static str,
    /// Static route path.
    pub path: &'static str,
}

/// One built HTTP request: the typed builder's output, ready for REST or MCP execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionRequest {
    /// HTTP method.
    pub method: &'static str,
    /// Static route path.
    pub path: &'static str,
    /// Typed request body serialized to JSON.
    pub body: Value,
}

/// Why a field value or builder failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionError {
    /// Human-readable message naming the field.
    pub message: String,
}

impl ActionError {
    /// Build an error for one field.
    #[must_use]
    pub fn field(field: &str, message: impl AsRef<str>) -> Self {
        Self {
            message: format!("{field}: {}", message.as_ref()),
        }
    }

    /// Build a general error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ActionError {}

/// Limits carrying only a maximum string length.
#[must_use]
pub fn string_limits(max_length: usize) -> FieldLimits {
    FieldLimits {
        max_length: Some(max_length),
        ..FieldLimits::default()
    }
}

/// Validate raw field values against an entry's descriptors, apply defaults and return the
/// normalized value map handed to the typed builder.
///
/// # Errors
///
/// [`ActionError`] for an unknown field, missing required field, wrong type, out-of-enum value
/// or violated limit.
pub fn validate_fields(
    entry: &ActionEntry,
    raw: &Map<String, Value>,
) -> Result<Map<String, Value>, ActionError> {
    for key in raw.keys() {
        if !entry.fields.iter().any(|field| field.name == key) {
            return Err(ActionError::field(key, "unknown field"));
        }
    }
    let mut values = Map::new();
    for field in &entry.fields {
        match raw.get(field.name) {
            Some(value) => {
                validate_value(field, value)?;
                values.insert(field.name.to_owned(), value.clone());
            }
            None => {
                if let Some(default) = &field.default {
                    validate_value(field, default)?;
                    values.insert(field.name.to_owned(), default.clone());
                } else if field.required {
                    return Err(ActionError::field(field.name, "is required"));
                }
            }
        }
    }
    Ok(values)
}

#[allow(clippy::too_many_lines)] // reason: one match arm per field kind.
fn validate_value(field: &FieldDescriptor, value: &Value) -> Result<(), ActionError> {
    match field.kind {
        FieldKind::String
        | FieldKind::Text
        | FieldKind::Path
        | FieldKind::Ref
        | FieldKind::Repo
        | FieldKind::File
        | FieldKind::Symbol
        | FieldKind::Snippet => validate_string(field, value, field.kind == FieldKind::Enum),
        FieldKind::Enum => validate_string(field, value, true),
        FieldKind::Integer => {
            let Some(number) = value.as_i64() else {
                return Err(ActionError::field(field.name, "must be an integer"));
            };
            if let Some(limits) = &field.limits {
                if let Some(min) = limits.min
                    && number < min
                {
                    return Err(ActionError::field(
                        field.name,
                        format!("must be at least {min}"),
                    ));
                }
                if let Some(max) = limits.max
                    && number > max
                {
                    return Err(ActionError::field(
                        field.name,
                        format!("must be at most {max}"),
                    ));
                }
            }
            Ok(())
        }
        FieldKind::Boolean => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err(ActionError::field(field.name, "must be a boolean"))
            }
        }
        FieldKind::NamedSources => {
            let Some(items) = value.as_array() else {
                return Err(ActionError::field(field.name, "must be a list"));
            };
            for item in items {
                let named: crate::domain::NamedSource = serde_json::from_value(item.clone())
                    .map_err(|error| {
                        ActionError::field(field.name, format!("invalid named source: {error}"))
                    })?;
                validate_source_fields(&named.source)
                    .map_err(|message| ActionError::field(field.name, message))?;
            }
            Ok(())
        }
        FieldKind::List => {
            let Some(items) = value.as_array() else {
                return Err(ActionError::field(field.name, "must be a list"));
            };
            validate_list_limits(field, items.len())?;
            for item in items {
                validate_item(field, item)?;
            }
            Ok(())
        }
        FieldKind::Edits => {
            let Some(items) = value.as_array() else {
                return Err(ActionError::field(field.name, "must be a list"));
            };
            validate_list_limits(field, items.len())?;
            for item in items {
                serde_json::from_value::<crate::workspace::EditOp>(item.clone()).map_err(
                    |error| ActionError::field(field.name, format!("invalid edit op: {error}")),
                )?;
            }
            Ok(())
        }
        FieldKind::TestCases => {
            let Some(items) = value.as_array() else {
                return Err(ActionError::field(field.name, "must be a list"));
            };
            validate_list_limits(field, items.len())?;
            for (index, item) in items.iter().enumerate() {
                if !item.is_object() {
                    return Err(ActionError::field(
                        field.name,
                        format!("item {} must be an object", index + 1),
                    ));
                }
            }
            Ok(())
        }
        FieldKind::Source => {
            let source = serde_json::from_value::<Source>(value.clone()).map_err(|error| {
                ActionError::field(field.name, format!("invalid source: {error}"))
            })?;
            validate_source_fields(&source)
                .map_err(|message| ActionError::field(field.name, message))?;
            Ok(())
        }
    }
}

fn validate_string(
    field: &FieldDescriptor,
    value: &Value,
    check_enum: bool,
) -> Result<(), ActionError> {
    let Some(text) = value.as_str() else {
        return Err(ActionError::field(field.name, "must be a string"));
    };
    if check_enum && !field.enum_values.contains(&text) {
        return Err(ActionError::field(
            field.name,
            format!("must be one of {}", field.enum_values.join(", ")),
        ));
    }
    if let Some(limits) = &field.limits {
        if let Some(max_length) = limits.max_length
            && text.len() > max_length
        {
            return Err(ActionError::field(
                field.name,
                format!("must be at most {max_length} bytes"),
            ));
        }
        if let Some(pattern) = limits.pattern {
            let regex = regex::Regex::new(pattern).map_err(|error| {
                ActionError::field(field.name, format!("invalid pattern {pattern:?}: {error}"))
            })?;
            if !regex.is_match(text) {
                return Err(ActionError::field(
                    field.name,
                    format!("must match {pattern}"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_list_limits(field: &FieldDescriptor, len: usize) -> Result<(), ActionError> {
    if let Some(limits) = &field.limits {
        if let Some(min_items) = limits.min_items
            && len < min_items
        {
            return Err(ActionError::field(
                field.name,
                format!("must have at least {min_items} items"),
            ));
        }
        if let Some(max_items) = limits.max_items
            && len > max_items
        {
            return Err(ActionError::field(
                field.name,
                format!("must have at most {max_items} items"),
            ));
        }
    }
    Ok(())
}

fn validate_item(field: &FieldDescriptor, item: &Value) -> Result<(), ActionError> {
    match field.item_kind.unwrap_or(FieldKind::String) {
        FieldKind::Enum => validate_string(field, item, true),
        FieldKind::Integer => {
            let Some(number) = item.as_i64() else {
                return Err(ActionError::field(field.name, "items must be integers"));
            };
            if let Some(limits) = &field.limits {
                if let Some(min) = limits.min
                    && number < min
                {
                    return Err(ActionError::field(
                        field.name,
                        format!("items must be at least {min}"),
                    ));
                }
                if let Some(max) = limits.max
                    && number > max
                {
                    return Err(ActionError::field(
                        field.name,
                        format!("items must be at most {max}"),
                    ));
                }
            }
            Ok(())
        }
        FieldKind::Source | FieldKind::Edits | FieldKind::NamedSources | FieldKind::TestCases => {
            if item.is_object() {
                Ok(())
            } else {
                Err(ActionError::field(field.name, "items must be objects"))
            }
        }
        _ => validate_string(field, item, false),
    }
}

/// Read an optional string field.
#[must_use]
pub fn string(values: &Map<String, Value>, key: &str) -> Option<String> {
    values.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Read a required string field (validation already proved it exists).
///
/// # Errors
///
/// [`ActionError`] when the field is absent.
pub fn required_string(values: &Map<String, Value>, key: &str) -> Result<String, ActionError> {
    string(values, key).ok_or_else(|| ActionError::field(key, "is required"))
}

/// Read an optional boolean field.
#[must_use]
pub fn boolean(values: &Map<String, Value>, key: &str) -> Option<bool> {
    values.get(key).and_then(Value::as_bool)
}

/// Read an optional u32 field.
///
/// # Errors
///
/// [`ActionError`] when the value is out of `u32` range.
pub fn u32_field(values: &Map<String, Value>, key: &str) -> Result<Option<u32>, ActionError> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    let raw = value
        .as_i64()
        .ok_or_else(|| ActionError::field(key, "must be an integer"))?;
    u32::try_from(raw)
        .map(Some)
        .map_err(|_| ActionError::field(key, "is out of range"))
}

/// Read an optional u64 field.
///
/// # Errors
///
/// [`ActionError`] when the value is negative or not an integer.
pub fn u64_field(values: &Map<String, Value>, key: &str) -> Result<Option<u64>, ActionError> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    let raw = value
        .as_i64()
        .ok_or_else(|| ActionError::field(key, "must be an integer"))?;
    u64::try_from(raw)
        .map(Some)
        .map_err(|_| ActionError::field(key, "must not be negative"))
}

/// Read an optional i64 field.
///
/// # Errors
///
/// [`ActionError`] when the value is not an integer.
pub fn i64_field(values: &Map<String, Value>, key: &str) -> Result<Option<i64>, ActionError> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    value
        .as_i64()
        .map(Some)
        .ok_or_else(|| ActionError::field(key, "must be an integer"))
}

/// Read an optional string-list field.
#[must_use]
pub fn string_list(values: &Map<String, Value>, key: &str) -> Vec<String> {
    values
        .get(key)
        .and_then(Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
}

/// Reject server-minted source fields exactly as `POST /api/jobs` does: a request may name only
/// an upload's `id`, and a git source may never carry its own `token`.
fn validate_source_fields(source: &Source) -> Result<(), String> {
    match source {
        Source::Git { token, .. } if token.is_some() => Err(
            "a git source's token is minted by the server, never supplied by a request".to_owned(),
        ),
        Source::Upload {
            url, token, sha256, ..
        } if url.is_some() || token.is_some() || sha256.is_some() => Err(
            "an upload source is created by the server: a request may set only its id".to_owned(),
        ),
        _ => Ok(()),
    }
}

/// Read an optional typed source field.
///
/// # Errors
///
/// [`ActionError`] when the value does not deserialize into [`Source`] or sets a server-minted
/// field (`upload` url/token/sha256 or a `git` token).
pub fn source_field(values: &Map<String, Value>, key: &str) -> Result<Option<Source>, ActionError> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    let source = serde_json::from_value(value.clone())
        .map_err(|error| ActionError::field(key, format!("invalid source: {error}")))?;
    validate_source_fields(&source).map_err(|message| ActionError::field(key, message))?;
    Ok(Some(source))
}

/// Read a typed list field by deserializing each item into `T`.
///
/// # Errors
///
/// [`ActionError`] when `key` is present but not a list or an item fails to deserialize.
pub fn typed_list<T: serde::de::DeserializeOwned>(
    values: &Map<String, Value>,
    key: &str,
) -> Result<Vec<T>, ActionError> {
    let Some(value) = values.get(key) else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| ActionError::field(key, "must be a list"))?;
    items
        .iter()
        .map(|item| {
            serde_json::from_value(item.clone())
                .map_err(|error| ActionError::field(key, format!("invalid item: {error}")))
        })
        .collect()
}

/// The typed body of `POST /api/jobs` built from catalog fields.
#[derive(Debug, Clone, Serialize)]
struct JobRequest<'a> {
    kind: JobKind,
    input: &'a JobInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<String>,
    timeout_seconds: u32,
}

/// Default job timeout in seconds, matching `POST /api/jobs`.
pub const DEFAULT_JOB_TIMEOUT_SECONDS: u32 = 900;

/// The Rust suite options shared by every catalog action that runs a test plan. `partition` is
/// for `test` alone: a `check` would repeat its lint steps in every shard.
#[must_use]
pub fn test_run_fields(partition: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::boolean(
            "no_fail_fast",
            "No fail fast",
            "Rust test/check only: run every test even after one failed.",
        ),
        FieldDescriptor::integer(
            "test_threads",
            "Test threads",
            "Rust test/check only: concurrent test processes, 1..=8.",
            1,
            i64::from(crate::domain::MAX_TEST_THREADS),
        ),
    ];
    if partition {
        fields.push(
            FieldDescriptor::string(
                "partition",
                "Partition",
                "Rust test only: run one shard, count:M/N or hash:M/N (N <= 64). Doctests run in \
                 shard 1.",
            )
            .limits(string_limits(16)),
        );
    }
    fields
}

/// What a Rust gate builds. `test_targets` is for kinds that only run tests.
#[must_use]
pub fn build_selection_fields(test_targets: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::list(
            "packages",
            "Packages",
            "Rust only: build, lint and test just these packages. Packages that depend on them \
             are not tested.",
        ),
        FieldDescriptor::list(
            "features",
            "Features",
            "Rust only: cargo features to enable, <feature> or <package>/<feature>.",
        ),
    ];
    if test_targets {
        fields.push(FieldDescriptor::list(
            "test_targets",
            "Test targets",
            "Rust test only: build and run just these integration test targets.",
        ));
    }
    fields
}

/// Build a typed `POST /api/jobs` request from catalog fields, letting `customize` set the
/// kind-specific typed spec on [`JobInput`].
///
/// # Errors
///
/// [`ActionError`] for a malformed profile, source, options value or a `customize` failure.
pub fn job_request(
    kind: JobKind,
    values: &Map<String, Value>,
    customize: impl FnOnce(&mut JobInput) -> Result<(), ActionError>,
) -> Result<ActionRequest, ActionError> {
    let mut input = JobInput::default();
    if let Some(profile) = string(values, "profile") {
        input.profile = serde_json::from_value::<Profile>(Value::String(profile))
            .map_err(|error| ActionError::field("profile", format!("invalid profile: {error}")))?;
    }
    if let Some(source) = source_field(values, "source")? {
        input.source = Some(source);
    }
    let mut options = JobOptions::default();
    if let Some(value) = boolean(values, "skip_doc_tests") {
        options.skip_doc_tests = value;
    }
    if let Some(value) = string(values, "test_filter") {
        options.test_filter = Some(value);
    }
    if let Some(value) = boolean(values, "coverage") {
        options.coverage = value;
    }
    if let Some(value) = boolean(values, "list_tests") {
        options.list_tests = value;
    }
    if let Some(value) = boolean(values, "race") {
        options.race = value;
    }
    if let Some(value) = boolean(values, "integration") {
        options.integration = value;
    }
    let build_args = string_list(values, "build_args");
    if !build_args.is_empty() {
        options.build_args = build_args;
    }
    if let Some(value) = boolean(values, "no_fail_fast") {
        options.no_fail_fast = value;
    }
    options.partition = string(values, "partition");
    options.test_threads = u32_field(values, "test_threads")?;
    options.packages = string_list(values, "packages");
    options.features = string_list(values, "features");
    options.test_targets = string_list(values, "test_targets");
    if !options.is_default() {
        input.options = options;
    }
    customize(&mut input)?;
    let request = JobRequest {
        kind,
        input: &input,
        idempotency_key: string(values, "idempotency_key"),
        timeout_seconds: u32_field(values, "timeout_seconds")?
            .unwrap_or(DEFAULT_JOB_TIMEOUT_SECONDS),
    };
    let body = serde_json::to_value(&request)
        .map_err(|error| ActionError::new(format!("serialize job request: {error}")))?;
    Ok(ActionRequest {
        method: "POST",
        path: "/api/jobs",
        body,
    })
}
