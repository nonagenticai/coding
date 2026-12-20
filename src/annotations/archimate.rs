//! Allowed `ArchiMate` 3.2 layers, element types and relationship types for classification
//! proposals, plus pure validation of proposal content.
//!
//! The service never generates an `ArchiMate` classification. The classification bundle exposes
//! this closed schema, and a caller may record a proposal as an annotation (`kind = "proposal"`)
//! only when every element type and layer it names is on this list.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::workspace::{Tree, validate_path};

/// `ArchiMate` version the allowed type list follows.
pub const ARCHIMATE_VERSION: &str = "archimate-3.2";
/// Largest number of elements one proposal may carry.
pub const MAX_PROPOSAL_ELEMENTS: usize = 200;
/// Largest number of relationships one proposal may carry.
pub const MAX_PROPOSAL_RELATIONSHIPS: usize = 500;
/// Largest number of source references one element may carry.
pub const MAX_ELEMENT_SOURCE_REFS: usize = 50;
/// Largest element name or id length, in bytes.
const MAX_ELEMENT_NAME_BYTES: usize = 200;
/// Largest element description length, in bytes.
const MAX_ELEMENT_DESCRIPTION_BYTES: usize = 2_000;
/// Largest proposal notes length, in bytes.
const MAX_PROPOSAL_NOTES_BYTES: usize = 4_000;

/// Closed `ArchiMate` layer table. Each layer lists its allowed element types in `snake_case`.
pub const ARCHIMATE_LAYERS: &[(&str, &[&str])] = &[
    (
        "strategy",
        &["resource", "capability", "value_stream", "course_of_action"],
    ),
    (
        "business",
        &[
            "business_actor",
            "business_role",
            "business_collaboration",
            "business_interface",
            "business_process",
            "business_function",
            "business_interaction",
            "business_event",
            "business_service",
            "business_object",
            "contract",
            "representation",
            "product",
        ],
    ),
    (
        "application",
        &[
            "application_component",
            "application_collaboration",
            "application_interface",
            "application_function",
            "application_interaction",
            "application_process",
            "application_event",
            "application_service",
            "data_object",
        ],
    ),
    (
        "technology",
        &[
            "node",
            "device",
            "system_software",
            "technology_collaboration",
            "technology_interface",
            "technology_function",
            "technology_interaction",
            "technology_process",
            "technology_event",
            "technology_service",
            "artifact",
            "communication_network",
            "path",
        ],
    ),
    (
        "physical",
        &["equipment", "facility", "distribution_network", "material"],
    ),
    (
        "motivation",
        &[
            "stakeholder",
            "driver",
            "assessment",
            "goal",
            "outcome",
            "principle",
            "requirement",
            "constraint",
            "meaning",
            "value",
        ],
    ),
    (
        "implementation_migration",
        &[
            "work_package",
            "deliverable",
            "implementation_event",
            "plateau",
            "gap",
        ],
    ),
    ("composite", &["grouping", "location"]),
];

/// Allowed `ArchiMate` relationship types.
pub const ARCHIMATE_RELATIONSHIP_TYPES: &[&str] = &[
    "association",
    "realization",
    "dependency",
    "access",
    "influence",
    "triggering",
    "flow",
    "serving",
    "assignment",
    "aggregation",
    "composition",
    "specialization",
];

/// Keys allowed on one proposed element.
const ELEMENT_KEYS: &[&str] = &[
    "id",
    "name",
    "archimate_type",
    "layer",
    "description",
    "source_refs",
];

/// Keys allowed on one proposed relationship.
const RELATIONSHIP_KEYS: &[&str] = &["type", "from", "to", "description", "name"];

/// Keys allowed at the top level of a proposal content object.
const PROPOSAL_KEYS: &[&str] = &["elements", "relationships", "notes", "archimate_version"];

/// Keys allowed on one source reference.
const SOURCE_REF_KEYS: &[&str] = &["path", "start_line", "end_line"];

/// One `ArchiMate` layer with its allowed element types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ArchimateLayer {
    /// Layer name in `snake_case`.
    pub name: String,
    /// Allowed element types in this layer.
    pub element_types: Vec<String>,
}

/// Wire schema of the allowed `ArchiMate` types and relationships.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ArchimateSchema {
    /// `ArchiMate` version string.
    pub version: String,
    /// Allowed layers and their element types.
    pub layers: Vec<ArchimateLayer>,
    /// Allowed relationship types.
    pub relationship_types: Vec<String>,
}

/// Build the allowed `ArchiMate` schema document.
#[must_use]
pub fn schema() -> ArchimateSchema {
    ArchimateSchema {
        version: ARCHIMATE_VERSION.to_owned(),
        layers: ARCHIMATE_LAYERS
            .iter()
            .map(|(name, types)| ArchimateLayer {
                name: (*name).to_owned(),
                element_types: types.iter().map(|value| (*value).to_owned()).collect(),
            })
            .collect(),
        relationship_types: ARCHIMATE_RELATIONSHIP_TYPES
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    }
}

/// The layer that owns `element_type`, when the type is allowed.
#[must_use]
pub fn layer_of_type(element_type: &str) -> Option<&'static str> {
    ARCHIMATE_LAYERS
        .iter()
        .find(|(_, types)| types.contains(&element_type))
        .map(|(layer, _)| *layer)
}

/// Whether `layer` is an allowed `ArchiMate` layer name.
#[must_use]
pub fn is_allowed_layer(layer: &str) -> bool {
    ARCHIMATE_LAYERS
        .iter()
        .any(|(candidate, _)| *candidate == layer)
}

/// Whether `relationship` is an allowed `ArchiMate` relationship type.
#[must_use]
pub fn is_allowed_relationship(relationship: &str) -> bool {
    ARCHIMATE_RELATIONSHIP_TYPES.contains(&relationship)
}

fn bound_text(value: &Value, field: &str, max: usize) -> Result<String, String> {
    let Some(text) = value.as_str() else {
        return Err(format!("{field} must be a string"));
    };
    if text.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if text.len() > max {
        return Err(format!("{field} must be at most {max} bytes"));
    }
    if text.contains('\0') {
        return Err(format!("{field} must not contain NUL"));
    }
    Ok(text.to_owned())
}

fn check_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{context}: unknown field {key:?}"));
        }
    }
    Ok(())
}

fn validate_source_refs(
    element: &serde_json::Map<String, Value>,
    context: &str,
) -> Result<(), String> {
    let Some(value) = element.get("source_refs") else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        return Err(format!("{context}.source_refs must be a list"));
    };
    if items.len() > MAX_ELEMENT_SOURCE_REFS {
        return Err(format!(
            "{context}.source_refs must have at most {MAX_ELEMENT_SOURCE_REFS} entries"
        ));
    }
    for (index, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            return Err(format!("{context}.source_refs[{index}] must be an object"));
        };
        check_keys(
            object,
            SOURCE_REF_KEYS,
            &format!("{context}.source_refs[{index}]"),
        )?;
        let Some(path) = object.get("path") else {
            return Err(format!("{context}.source_refs[{index}].path is required"));
        };
        bound_text(
            path,
            &format!("{context}.source_refs[{index}].path"),
            crate::routes::annotations::engine::types::MAX_SCOPE_STRING_BYTES,
        )?;
        for line_key in ["start_line", "end_line"] {
            if let Some(line) = object.get(line_key) {
                let Some(number) = line.as_u64() else {
                    return Err(format!(
                        "{context}.source_refs[{index}].{line_key} must be a non-negative integer"
                    ));
                };
                if number == 0 || number > u64::from(u32::MAX) {
                    return Err(format!(
                        "{context}.source_refs[{index}].{line_key} must be 1..=4294967295"
                    ));
                }
            }
        }
        if let (Some(start), Some(end)) = (
            object.get("start_line").and_then(Value::as_u64),
            object.get("end_line").and_then(Value::as_u64),
        ) && end < start
        {
            return Err(format!(
                "{context}.source_refs[{index}]: end_line must be >= start_line"
            ));
        }
    }
    Ok(())
}

fn validate_element(index: usize, value: &Value) -> Result<(), String> {
    let context = format!("elements[{index}]");
    let Some(element) = value.as_object() else {
        return Err(format!("{context} must be an object"));
    };
    check_keys(element, ELEMENT_KEYS, &context)?;
    if let Some(id) = element.get("id") {
        bound_text(id, &format!("{context}.id"), MAX_ELEMENT_NAME_BYTES)?;
    }
    let Some(name) = element.get("name") else {
        return Err(format!("{context}.name is required"));
    };
    bound_text(name, &format!("{context}.name"), MAX_ELEMENT_NAME_BYTES)?;
    let Some(type_value) = element.get("archimate_type") else {
        return Err(format!("{context}.archimate_type is required"));
    };
    let Some(element_type) = type_value.as_str() else {
        return Err(format!("{context}.archimate_type must be a string"));
    };
    let Some(expected_layer) = layer_of_type(element_type) else {
        return Err(format!(
            "{context}.archimate_type {element_type:?} is not an allowed ArchiMate element type"
        ));
    };
    if let Some(layer_value) = element.get("layer") {
        let Some(layer) = layer_value.as_str() else {
            return Err(format!("{context}.layer must be a string"));
        };
        if !is_allowed_layer(layer) {
            return Err(format!(
                "{context}.layer {layer:?} is not an allowed ArchiMate layer"
            ));
        }
        if layer != expected_layer {
            return Err(format!(
                "{context}.layer {layer:?} does not match element type {element_type:?} (layer {expected_layer:?})"
            ));
        }
    }
    if let Some(description) = element.get("description") {
        let Some(text) = description.as_str() else {
            return Err(format!("{context}.description must be a string"));
        };
        if text.len() > MAX_ELEMENT_DESCRIPTION_BYTES {
            return Err(format!(
                "{context}.description must be at most {MAX_ELEMENT_DESCRIPTION_BYTES} bytes"
            ));
        }
    }
    validate_source_refs(element, &context)
}

fn validate_relationship(index: usize, value: &Value) -> Result<(), String> {
    let context = format!("relationships[{index}]");
    let Some(relationship) = value.as_object() else {
        return Err(format!("{context} must be an object"));
    };
    check_keys(relationship, RELATIONSHIP_KEYS, &context)?;
    let Some(type_value) = relationship.get("type") else {
        return Err(format!("{context}.type is required"));
    };
    let Some(relationship_type) = type_value.as_str() else {
        return Err(format!("{context}.type must be a string"));
    };
    if !is_allowed_relationship(relationship_type) {
        return Err(format!(
            "{context}.type {relationship_type:?} is not an allowed ArchiMate relationship type"
        ));
    }
    for key in ["from", "to"] {
        let Some(value) = relationship.get(key) else {
            return Err(format!("{context}.{key} is required"));
        };
        bound_text(value, &format!("{context}.{key}"), MAX_ELEMENT_NAME_BYTES)?;
    }
    for key in ["name", "description"] {
        if let Some(value) = relationship.get(key) {
            let Some(text) = value.as_str() else {
                return Err(format!("{context}.{key} must be a string"));
            };
            if text.len() > MAX_ELEMENT_DESCRIPTION_BYTES {
                return Err(format!(
                    "{context}.{key} must be at most {MAX_ELEMENT_DESCRIPTION_BYTES} bytes"
                ));
            }
        }
    }
    Ok(())
}

/// Validate a classification proposal content object against the closed `ArchiMate` schema.
///
/// # Errors
///
/// A message naming the first malformed field, unknown key, invalid layer, unknown element type
/// or unknown relationship type.
pub fn validate_proposal_content(content: &Value) -> Result<(), String> {
    let Some(object) = content.as_object() else {
        return Err("proposal content must be a JSON object".to_owned());
    };
    check_keys(object, PROPOSAL_KEYS, "proposal")?;
    if let Some(version) = object.get("archimate_version") {
        let Some(text) = version.as_str() else {
            return Err("proposal.archimate_version must be a string".to_owned());
        };
        if text != ARCHIMATE_VERSION {
            return Err(format!(
                "proposal.archimate_version {text:?} must be {ARCHIMATE_VERSION:?}"
            ));
        }
    }
    if let Some(notes) = object.get("notes") {
        let Some(text) = notes.as_str() else {
            return Err("proposal.notes must be a string".to_owned());
        };
        if text.len() > MAX_PROPOSAL_NOTES_BYTES {
            return Err(format!(
                "proposal.notes must be at most {MAX_PROPOSAL_NOTES_BYTES} bytes"
            ));
        }
    }
    let Some(elements_value) = object.get("elements") else {
        return Err("proposal.elements is required".to_owned());
    };
    let Some(elements) = elements_value.as_array() else {
        return Err("proposal.elements must be a list".to_owned());
    };
    if elements.is_empty() {
        return Err("proposal.elements must carry at least one element".to_owned());
    }
    if elements.len() > MAX_PROPOSAL_ELEMENTS {
        return Err(format!(
            "proposal.elements must have at most {MAX_PROPOSAL_ELEMENTS} entries"
        ));
    }
    for (index, element) in elements.iter().enumerate() {
        validate_element(index, element)?;
    }
    if let Some(relationships_value) = object.get("relationships") {
        let Some(relationships) = relationships_value.as_array() else {
            return Err("proposal.relationships must be a list".to_owned());
        };
        if relationships.len() > MAX_PROPOSAL_RELATIONSHIPS {
            return Err(format!(
                "proposal.relationships must have at most {MAX_PROPOSAL_RELATIONSHIPS} entries"
            ));
        }
        for (index, relationship) in relationships.iter().enumerate() {
            validate_relationship(index, relationship)?;
        }
    }
    Ok(())
}

/// Result of grounding a proposal's `source_refs` against a pinned workspace tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingReport {
    /// `checked`, `abstained` or `not_applicable`.
    pub status: String,
    /// Why grounding abstained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Source references whose path was checked in the tree.
    pub refs_checked: usize,
    /// Source references with line numbers that could not be verified (non-text file).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub lines_unverifiable: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // reason: signature required by serde skip_serializing_if.
fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn source_refs_of(content: &Value) -> Vec<(String, Option<u32>, Option<u32>)> {
    let mut refs = Vec::new();
    let Some(elements) = content.get("elements").and_then(Value::as_array) else {
        return refs;
    };
    for element in elements {
        let Some(items) = element.get("source_refs").and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let Some(path) = item.get("path").and_then(Value::as_str) else {
                continue;
            };
            let start = item
                .get("start_line")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            let end = item
                .get("end_line")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            refs.push((path.to_owned(), start, end));
        }
    }
    refs
}

/// Whether a proposal carries at least one `source_refs` path.
#[must_use]
pub fn has_source_refs(content: &Value) -> bool {
    !source_refs_of(content).is_empty()
}

/// Validate a proposal's closed `ArchiMate` shape, then ground its `source_refs` against `tree`.
///
/// When `tree` is `None` (for example a job target with no pinned revision) the check abstains
/// with `status = "abstained"` rather than pretending the references were verified. Shape and
/// line-ordering rules are always enforced.
///
/// # Errors
///
/// A message naming the first malformed field or a source reference whose path is invalid,
/// absent from the pinned tree, or whose line range exceeds the file.
pub fn validate_proposal_content_grounded(
    content: &Value,
    tree: Option<&Tree>,
) -> Result<GroundingReport, String> {
    validate_proposal_content(content)?;
    let refs = source_refs_of(content);
    if refs.is_empty() {
        return Ok(GroundingReport {
            status: "not_applicable".to_owned(),
            reason: None,
            refs_checked: 0,
            lines_unverifiable: 0,
        });
    }
    let Some(tree) = tree else {
        return Ok(GroundingReport {
            status: "abstained".to_owned(),
            reason: Some(
                "no pinned workspace tree is available for this target; source_refs were not checked against files"
                    .to_owned(),
            ),
            refs_checked: 0,
            lines_unverifiable: 0,
        });
    };
    // Walk the original structure to keep element/index context in error messages.
    let mut checked = 0usize;
    let mut unverifiable = 0usize;
    if let Some(elements) = content.get("elements").and_then(Value::as_array) {
        for (element_index, element) in elements.iter().enumerate() {
            let Some(items) = element.get("source_refs").and_then(Value::as_array) else {
                continue;
            };
            for (ref_index, item) in items.iter().enumerate() {
                let location = format!("elements[{element_index}].source_refs[{ref_index}]");
                let Some(path) = item.get("path").and_then(Value::as_str) else {
                    continue;
                };
                validate_path(path).map_err(|_| {
                    format!("{location}.path {path:?} is not a valid workspace-relative path")
                })?;
                let Some(file) = tree.get(path) else {
                    return Err(format!(
                        "{location}.path {path:?} does not exist in the pinned workspace tree"
                    ));
                };
                if file.symlink {
                    return Err(format!(
                        "{location}.path {path:?} is a symlink, not a regular file"
                    ));
                }
                checked += 1;
                let start = item
                    .get("start_line")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok());
                let end = item
                    .get("end_line")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok());
                if start.is_none() && end.is_none() {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&file.data) else {
                    unverifiable += 1;
                    continue;
                };
                if crate::workspace::is_binary(&file.data) {
                    unverifiable += 1;
                    continue;
                }
                let line_count = u64::try_from(text.lines().count()).unwrap_or(u64::MAX);
                if let Some(start) = start
                    && u64::from(start) > line_count
                {
                    return Err(format!(
                        "{location}.start_line {start} exceeds the {line_count} line(s) of {path:?}"
                    ));
                }
                if let Some(end) = end
                    && u64::from(end) > line_count
                {
                    return Err(format!(
                        "{location}.end_line {end} exceeds the {line_count} line(s) of {path:?}"
                    ));
                }
            }
        }
    }
    Ok(GroundingReport {
        status: "checked".to_owned(),
        reason: None,
        refs_checked: checked,
        lines_unverifiable: unverifiable,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schema_lists_every_layer_and_type() {
        let document = schema();
        assert_eq!(document.version, ARCHIMATE_VERSION);
        assert_eq!(document.layers.len(), ARCHIMATE_LAYERS.len());
        assert!(
            document
                .layers
                .iter()
                .any(|layer| layer.name == "application")
        );
        assert_eq!(layer_of_type("application_component"), Some("application"));
        assert_eq!(layer_of_type("node"), Some("technology"));
        assert!(layer_of_type("made_up_type").is_none());
        assert!(is_allowed_relationship("serving"));
        assert!(!is_allowed_relationship("invented"));
    }

    #[test]
    fn valid_proposal_passes() {
        let proposal = json!({
            "archimate_version": ARCHIMATE_VERSION,
            "elements": [
                {
                    "id": "e1",
                    "name": "Coding API",
                    "archimate_type": "application_service",
                    "layer": "application",
                    "description": "HTTP service",
                    "source_refs": [{"path": "src/routes/mod.rs", "start_line": 1, "end_line": 5}]
                },
                {
                    "name": "Postgres",
                    "archimate_type": "node"
                }
            ],
            "relationships": [
                {"type": "serving", "from": "Coding API", "to": "Postgres"}
            ],
            "notes": "recorded by reviewer"
        });
        assert!(validate_proposal_content(&proposal).is_ok());
    }

    #[test]
    fn unknown_element_type_is_rejected() {
        let proposal = json!({
            "elements": [{"name": "Thing", "archimate_type": "quantum_widget"}]
        });
        let error = validate_proposal_content(&proposal).expect_err("must reject");
        assert!(error.contains("not an allowed ArchiMate element type"));
    }

    #[test]
    fn mismatched_layer_is_rejected() {
        let proposal = json!({
            "elements": [{
                "name": "Thing",
                "archimate_type": "application_component",
                "layer": "business"
            }]
        });
        let error = validate_proposal_content(&proposal).expect_err("must reject");
        assert!(error.contains("does not match element type"));
    }

    #[test]
    fn unknown_keys_and_relationships_are_rejected() {
        let unknown_key = json!({
            "elements": [{"name": "Thing", "archimate_type": "node", "colour": "red"}]
        });
        assert!(validate_proposal_content(&unknown_key).is_err());
        let unknown_rel = json!({
            "elements": [{"name": "Thing", "archimate_type": "node"}],
            "relationships": [{"type": "teleports", "from": "a", "to": "b"}]
        });
        assert!(validate_proposal_content(&unknown_rel).is_err());
    }

    #[test]
    fn empty_elements_and_over_caps_are_rejected() {
        assert!(validate_proposal_content(&json!({"elements": []})).is_err());
        let too_many: Vec<Value> = (0..=MAX_PROPOSAL_ELEMENTS)
            .map(|index| json!({"name": format!("n{index}"), "archimate_type": "node"}))
            .collect();
        let proposal = json!({"elements": too_many});
        assert!(validate_proposal_content(&proposal).is_err());
        let bad_version = json!({
            "archimate_version": "archimate-2.0",
            "elements": [{"name": "n", "archimate_type": "node"}]
        });
        assert!(validate_proposal_content(&bad_version).is_err());
    }
}
