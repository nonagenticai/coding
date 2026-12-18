//! Shared parser output types, matching the reference scanner's data model.

use std::collections::BTreeMap;

/// One query parameter declared by a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryParam {
    /// Parameter name.
    pub name: String,
    /// Whether the parameter is required.
    pub required: bool,
    /// Type annotation (Python spelling, e.g. `str`, `int`).
    pub type_annotation: String,
}

/// One field of a Pydantic/OpenAPI model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelField {
    /// Field name.
    pub name: String,
    /// Type annotation (Python spelling).
    pub type_annotation: String,
    /// Whether the field has no default.
    pub required: bool,
    /// Default expression text, when present.
    pub default: Option<String>,
}

/// One Pydantic model or enum.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PydanticModel {
    /// Class name.
    pub name: String,
    /// Base class names.
    pub bases: Vec<String>,
    /// Fields (after inheritance resolution when resolved).
    pub fields: Vec<ModelField>,
    /// Whether the body declares a `@model_validator`.
    pub has_model_validator: bool,
    /// Enum member values.
    pub enum_values: Vec<String>,
    /// File declaring the model.
    pub file: String,
    /// 1-based line of the class declaration.
    pub line: u32,
}

/// All models parsed from a service's schemas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceSchema {
    /// Models keyed by class name.
    pub models: BTreeMap<String, PydanticModel>,
}

impl ServiceSchema {
    /// Merge another schema's models into this one (later entries replace earlier ones).
    pub fn merge(&mut self, other: ServiceSchema) {
        for (name, model) in other.models {
            self.models.insert(name, model);
        }
    }
}

/// A declared FastAPI/OpenAPI route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDefinition {
    /// Upper-case HTTP method.
    pub method: String,
    /// Declared path.
    pub path: String,
    /// Request body model name.
    pub request_model: Option<String>,
    /// Response model name.
    pub response_model: Option<String>,
    /// Declared query parameters.
    pub query_params: Vec<QueryParam>,
    /// Success status code (default 200).
    pub status_code: u16,
    /// File declaring the route.
    pub file: String,
    /// 1-based line of the route decorator/operation.
    pub line: u32,
    /// Handler function name or operationId.
    pub handler: Option<String>,
}

/// One parsed client HTTP call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientCall {
    /// Upper-case HTTP method.
    pub method: String,
    /// Raw path (query string removed), placeholders preserved.
    pub path: String,
    /// Payload field names (top-level literal object keys).
    pub payload_fields: Vec<String>,
    /// True when a payload exists but its fields could not be read.
    pub payload_opaque: bool,
    /// Model name when the payload is e.g. `payload.model_dump()`.
    pub payload_model: Option<String>,
    /// Response fields read from the call result.
    pub response_reads: Vec<String>,
    /// Query parameter names read from the URL or `params=`/options.
    pub query_params: Vec<String>,
    /// True when `params=`/query options are unreadable.
    pub query_params_opaque: bool,
    /// Enclosing function or caller name.
    pub caller: String,
    /// Source file.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// `literal` or `inferred`.
    pub method_source: String,
    /// `literal`, `variable` or `opaque`.
    pub path_source: String,
    /// Resolved base-URL variable name.
    pub base_url_var: Option<String>,
    /// `absent`, `resolved` or `unresolved`.
    pub base_url_source: String,
    /// True when the path contains a runtime interpolation (`f"..."`, `${...}`).
    pub dynamic: bool,
    /// Target URL hint for proxy forwarding.
    pub target_url: Option<String>,
    /// Bounded source snippet as evidence.
    pub snippet: String,
}

impl ClientCall {
    /// Default literal method source.
    #[must_use]
    pub fn literal() -> Self {
        Self {
            method_source: "literal".to_owned(),
            path_source: "literal".to_owned(),
            base_url_source: "absent".to_owned(),
            ..Self::default()
        }
    }
}

/// One parsed GraphQL document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GqlDocument {
    /// Exported/declared name (or file stem).
    pub name: String,
    /// Raw GraphQL source text.
    pub text: String,
    /// File declaring the document.
    pub file: String,
    /// 1-based line.
    pub line: u32,
}

/// Case-insensitive check that `path` has the given extension (without a leading dot).
#[must_use]
pub(crate) fn has_extension(path: &str, extension: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
}
