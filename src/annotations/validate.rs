//! Pure request validation for the evidence and annotation routes.
//!
//! Every bound and closed enum lives here so unit tests can exercise normalization and refusal
//! without a database.

use serde_json::{Map, Value};

use crate::routes::annotations::engine::archimate;
use crate::routes::annotations::engine::types::{
    ANNOTATION_KINDS, ANNOTATION_TARGET_KINDS, AnnotationKind, AnnotationTargetKind,
    CreateAnnotationRequest, DEFAULT_ANNOTATION_LIMIT, DEFAULT_EVIDENCE_ITEMS, EVIDENCE_SCHEMA,
    EvidenceScopeView, INSIGHT_TYPES, InsightType, ListAnnotationsRequest,
    MAX_ANNOTATION_AUTHOR_BYTES, MAX_ANNOTATION_BODY_BYTES, MAX_ANNOTATION_CONTENT_BYTES,
    MAX_ANNOTATION_LIMIT, MAX_ANNOTATION_SOURCE_BYTES, MAX_ANNOTATION_TITLE_BYTES,
    MAX_EVIDENCE_ITEMS, MAX_SCOPE_LANGUAGES, MAX_SCOPE_LIST_ITEMS, MAX_SCOPE_STRING_BYTES,
    SupersedeAnnotationRequest,
};

/// Validated scope plus resolved item cap shared by every evidence request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEvidenceQuery {
    /// Normalized workspace id (still validated as UUID).
    pub workspace_id: String,
    /// Optional requested revision.
    pub revision: Option<i64>,
    /// Scope selection.
    pub scope: EvidenceScopeView,
    /// Resolved maximum findings/items.
    pub max_items: u32,
}

/// Validated annotation content fields (no target resolution yet).
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedAnnotationContent {
    /// Parsed annotation kind.
    pub kind: AnnotationKind,
    /// Validated title.
    pub title: String,
    /// Validated body (empty when omitted).
    pub body: String,
    /// Validated JSON object content (empty object when omitted).
    pub content: Value,
    /// Validated author.
    pub author: String,
    /// Validated source (default `api`).
    pub source: String,
}

/// Validated create request before workspace/job ownership resolution.
#[derive(Debug, Clone)]
pub struct ValidatedCreate {
    /// Parsed target kind.
    pub target_kind: AnnotationTargetKind,
    /// Workspace id, when supplied.
    pub workspace_id: Option<String>,
    /// Optional revision (workspace revision targets only).
    pub revision: Option<i64>,
    /// Job id, when supplied.
    pub job_id: Option<String>,
    /// Validated content fields.
    pub content: ValidatedAnnotationContent,
}

/// Validated list request.
#[derive(Debug, Clone)]
pub struct ValidatedList {
    /// Optional workspace id filter.
    pub workspace_id: Option<String>,
    /// Optional revision filter.
    pub revision: Option<i64>,
    /// Optional job id filter.
    pub job_id: Option<String>,
    /// Optional kind filter.
    pub kind: Option<AnnotationKind>,
    /// Include superseded rows.
    pub include_superseded: bool,
    /// Include soft-deleted rows.
    pub include_deleted: bool,
    /// Resolved row limit.
    pub limit: u32,
}

/// Validate a workspace id as a 36-character UUID.
///
/// # Errors
///
/// A message when the id is not a UUID.
pub fn validate_workspace_id(value: &str) -> Result<String, String> {
    crate::domain::validate_uuid(value, "workspace_id").map_err(|error| error.message)?;
    Ok(value.to_owned())
}

fn validate_uuid(value: &str, field: &str) -> Result<String, String> {
    crate::domain::validate_uuid(value, field).map_err(|error| error.message)?;
    Ok(value.to_owned())
}

fn validate_scope_list(
    items: &[String],
    field: &str,
    max_items: usize,
    max_bytes: usize,
) -> Result<(), String> {
    if items.len() > max_items {
        return Err(format!("{field} must have at most {max_items} entries"));
    }
    for item in items {
        if item.is_empty() {
            return Err(format!("{field} entries must not be empty"));
        }
        if item.len() > max_bytes {
            return Err(format!("{field} entries must be at most {max_bytes} bytes"));
        }
        if item.chars().any(char::is_control) {
            return Err(format!(
                "{field} entries must not contain control characters"
            ));
        }
    }
    Ok(())
}

/// Validate and normalize a scope selection.
///
/// # Errors
///
/// A message when a prefix, glob list or language list exceeds its bound.
pub fn validate_scope(
    path_prefix: Option<&str>,
    include: &[String],
    exclude: &[String],
    languages: &[String],
) -> Result<EvidenceScopeView, String> {
    if let Some(prefix) = path_prefix {
        if prefix.len() > MAX_SCOPE_STRING_BYTES {
            return Err(format!(
                "path_prefix must be at most {MAX_SCOPE_STRING_BYTES} bytes"
            ));
        }
        if prefix.chars().any(char::is_control) || prefix.contains('\\') {
            return Err(
                "path_prefix must not contain control characters or backslashes".to_owned(),
            );
        }
    }
    validate_scope_list(
        include,
        "include",
        MAX_SCOPE_LIST_ITEMS,
        MAX_SCOPE_STRING_BYTES,
    )?;
    validate_scope_list(
        exclude,
        "exclude",
        MAX_SCOPE_LIST_ITEMS,
        MAX_SCOPE_STRING_BYTES,
    )?;
    validate_scope_list(languages, "languages", MAX_SCOPE_LANGUAGES, 64)?;
    Ok(EvidenceScopeView {
        path_prefix: path_prefix.map(str::to_owned),
        include: include.to_vec(),
        exclude: exclude.to_vec(),
        languages: languages.to_vec(),
    })
}

/// Resolve and bound `max_items`.
///
/// # Errors
///
/// A message when `max_items` is outside `1..=MAX_EVIDENCE_ITEMS`.
pub fn resolve_max_items(max_items: Option<u32>) -> Result<u32, String> {
    let value = max_items.unwrap_or(DEFAULT_EVIDENCE_ITEMS);
    if value == 0 || value > MAX_EVIDENCE_ITEMS {
        return Err(format!("max_items must be 1..={MAX_EVIDENCE_ITEMS}"));
    }
    Ok(value)
}

/// Validate an optional revision pin.
///
/// # Errors
///
/// A message when the revision is negative.
pub fn validate_revision(revision: Option<i64>) -> Result<(), String> {
    if let Some(revision) = revision
        && revision < 0
    {
        return Err("revision must be >= 0".to_owned());
    }
    Ok(())
}

/// Parse an insight type wire value.
///
/// # Errors
///
/// A message listing the allowed insight types.
pub fn parse_insight_type(raw: &str) -> Result<InsightType, String> {
    InsightType::parse(raw).ok_or_else(|| {
        format!(
            "unknown insight_type {raw:?}; expected one of {}",
            INSIGHT_TYPES.join(", ")
        )
    })
}

/// Validate the shared evidence request fields.
///
/// # Errors
///
/// A message for an invalid workspace id, revision, scope or item cap.
pub fn validate_evidence_query(
    workspace_id: &str,
    revision: Option<i64>,
    path_prefix: Option<&str>,
    include: &[String],
    exclude: &[String],
    languages: &[String],
    max_items: Option<u32>,
) -> Result<ValidatedEvidenceQuery, String> {
    let workspace_id = validate_workspace_id(workspace_id)?;
    validate_revision(revision)?;
    let scope = validate_scope(path_prefix, include, exclude, languages)?;
    let max_items = resolve_max_items(max_items)?;
    Ok(ValidatedEvidenceQuery {
        workspace_id,
        revision,
        scope,
        max_items,
    })
}

fn validate_text_field(
    value: &str,
    field: &str,
    max_bytes: usize,
    allow_controls: bool,
) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{field} must not be blank"));
    }
    if value.len() > max_bytes {
        return Err(format!("{field} must be at most {max_bytes} bytes"));
    }
    if value.contains('\0') {
        return Err(format!("{field} must not contain NUL"));
    }
    if !allow_controls && value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

/// Validate annotation content fields and apply defaults.
///
/// # Errors
///
/// A message for an unknown kind, blank or oversized title/body/author/source, non-object or
/// oversized content, or an `ArchiMate` proposal that does not conform to the allowed schema.
pub fn validate_annotation_content(
    kind: &str,
    title: &str,
    body: Option<&str>,
    content: Option<&Value>,
    author: &str,
    source: Option<&str>,
) -> Result<ValidatedAnnotationContent, String> {
    let parsed_kind = AnnotationKind::parse(kind).ok_or_else(|| {
        format!(
            "unknown annotation kind {kind:?}; expected one of {}",
            ANNOTATION_KINDS.join(", ")
        )
    })?;
    validate_text_field(title, "title", MAX_ANNOTATION_TITLE_BYTES, false)?;
    let body = body.unwrap_or("");
    if body.len() > MAX_ANNOTATION_BODY_BYTES {
        return Err(format!(
            "body must be at most {MAX_ANNOTATION_BODY_BYTES} bytes"
        ));
    }
    if body.contains('\0') {
        return Err("body must not contain NUL".to_owned());
    }
    validate_text_field(author, "author", MAX_ANNOTATION_AUTHOR_BYTES, false)?;
    let source = source.unwrap_or("api");
    validate_text_field(source, "source", MAX_ANNOTATION_SOURCE_BYTES, false)?;
    let content_value = match content {
        Some(value) => value.clone(),
        None => Value::Object(Map::new()),
    };
    let Some(_object) = content_value.as_object() else {
        return Err("content must be a JSON object".to_owned());
    };
    let serialized = serde_json::to_vec(&content_value)
        .map_err(|error| format!("content is not serializable: {error}"))?;
    if serialized.len() > MAX_ANNOTATION_CONTENT_BYTES {
        return Err(format!(
            "content must be at most {MAX_ANNOTATION_CONTENT_BYTES} bytes serialized"
        ));
    }
    if parsed_kind == AnnotationKind::Proposal {
        archimate::validate_proposal_content(&content_value)?;
    }
    Ok(ValidatedAnnotationContent {
        kind: parsed_kind,
        title: title.to_owned(),
        body: body.to_owned(),
        content: content_value,
        author: author.to_owned(),
        source: source.to_owned(),
    })
}

/// Validate a proposal's shape and ground its `source_refs` against an optional pinned tree.
///
/// # Errors
///
/// A message from shape validation or from a source reference that does not ground in `tree`.
pub fn validate_proposal_grounding(
    content: &Value,
    tree: Option<&crate::workspace::Tree>,
) -> Result<archimate::GroundingReport, String> {
    archimate::validate_proposal_content_grounded(content, tree)
}

/// Parsed annotation target fields: kind, workspace id, revision and job id.
type TargetShape = (
    AnnotationTargetKind,
    Option<String>,
    Option<i64>,
    Option<String>,
);

/// Validate the target shape of a create request (ownership is resolved by the store).
///
/// # Errors
///
/// A message for an unknown target kind, missing/forbidden target fields, revision shape or id
/// format.
pub fn validate_target_shape(
    target_kind: &str,
    workspace_id: Option<&str>,
    revision: Option<i64>,
    job_id: Option<&str>,
) -> Result<TargetShape, String> {
    let parsed = AnnotationTargetKind::parse(target_kind).ok_or_else(|| {
        format!(
            "unknown target_kind {target_kind:?}; expected one of {}",
            ANNOTATION_TARGET_KINDS.join(", ")
        )
    })?;
    validate_revision(revision)?;
    match parsed {
        AnnotationTargetKind::WorkspaceRevision => {
            let Some(workspace_id) = workspace_id else {
                return Err(
                    "workspace_id is required for target_kind workspace_revision".to_owned(),
                );
            };
            if job_id.is_some() {
                return Err("job_id is not allowed for target_kind workspace_revision".to_owned());
            }
            let workspace_id = validate_workspace_id(workspace_id)?;
            Ok((parsed, Some(workspace_id), revision, None))
        }
        AnnotationTargetKind::Job => {
            if revision.is_some() {
                return Err("revision is not allowed for target_kind job".to_owned());
            }
            let Some(job_id) = job_id else {
                return Err("job_id is required for target_kind job".to_owned());
            };
            let job_id = validate_uuid(job_id, "job_id")?;
            let workspace_id = match workspace_id {
                Some(id) => Some(validate_workspace_id(id)?),
                None => None,
            };
            Ok((parsed, workspace_id, None, Some(job_id)))
        }
    }
}

/// Validate a create request purely (before target ownership resolution).
///
/// # Errors
///
/// A message from target or content validation.
pub fn validate_create_request(req: &CreateAnnotationRequest) -> Result<ValidatedCreate, String> {
    let (target_kind, workspace_id, revision, job_id) = validate_target_shape(
        &req.target_kind,
        req.workspace_id.as_deref(),
        req.revision,
        req.job_id.as_deref(),
    )?;
    let content = validate_annotation_content(
        &req.kind,
        &req.title,
        req.body.as_deref(),
        req.content.as_ref(),
        &req.author,
        req.source.as_deref(),
    )?;
    Ok(ValidatedCreate {
        target_kind,
        workspace_id,
        revision,
        job_id,
        content,
    })
}

/// Validate a supersede request purely (the old annotation's target comes from the database).
///
/// # Errors
///
/// A message for an invalid id or invalid replacement content.
pub fn validate_supersede_request(
    req: &SupersedeAnnotationRequest,
) -> Result<(String, ValidatedAnnotationContent), String> {
    let id = validate_uuid(&req.id, "id")?;
    let content = validate_annotation_content(
        &req.kind,
        &req.title,
        req.body.as_deref(),
        req.content.as_ref(),
        &req.author,
        req.source.as_deref(),
    )?;
    Ok((id, content))
}

/// Validate and normalize a list request.
///
/// # Errors
///
/// A message when no target filter is supplied, an id/revision/kind/limit is invalid.
pub fn validate_list_request(req: &ListAnnotationsRequest) -> Result<ValidatedList, String> {
    if req.workspace_id.is_none() && req.job_id.is_none() {
        return Err("list requires workspace_id or job_id".to_owned());
    }
    if req.revision.is_some() && req.workspace_id.is_none() {
        return Err("revision filter requires workspace_id".to_owned());
    }
    validate_revision(req.revision)?;
    let workspace_id = match req.workspace_id.as_deref() {
        Some(id) => Some(validate_workspace_id(id)?),
        None => None,
    };
    let job_id = match req.job_id.as_deref() {
        Some(id) => Some(validate_uuid(id, "job_id")?),
        None => None,
    };
    let kind = match req.kind.as_deref() {
        Some(raw) => Some(AnnotationKind::parse(raw).ok_or_else(|| {
            format!(
                "unknown annotation kind {raw:?}; expected one of {}",
                ANNOTATION_KINDS.join(", ")
            )
        })?),
        None => None,
    };
    let limit = req.limit.unwrap_or(DEFAULT_ANNOTATION_LIMIT);
    if limit == 0 || limit > MAX_ANNOTATION_LIMIT {
        return Err(format!("limit must be 1..={MAX_ANNOTATION_LIMIT}"));
    }
    Ok(ValidatedList {
        workspace_id,
        revision: req.revision,
        job_id,
        kind,
        include_superseded: req.include_superseded,
        include_deleted: req.include_deleted,
        limit,
    })
}

/// Validate an annotation id request.
///
/// # Errors
///
/// A message when the id is not a UUID.
pub fn validate_annotation_id(id: &str) -> Result<String, String> {
    validate_uuid(id, "id")
}

/// The evidence schema id, re-exported for validation tests.
#[must_use]
pub fn evidence_schema() -> &'static str {
    EVIDENCE_SCHEMA
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::routes::annotations::engine::types::MAX_SOURCE_SLICE_BYTES;

    #[test]
    fn scope_and_limits_are_bounded() {
        let scope = validate_scope(
            Some("src"),
            &["**/*.rs".to_owned()],
            &[],
            &["rust".to_owned()],
        )
        .expect("valid scope");
        assert_eq!(scope.path_prefix.as_deref(), Some("src"));
        assert_eq!(
            resolve_max_items(None).expect("default"),
            DEFAULT_EVIDENCE_ITEMS
        );
        assert!(resolve_max_items(Some(0)).is_err());
        assert!(resolve_max_items(Some(MAX_EVIDENCE_ITEMS + 1)).is_err());
        assert!(validate_revision(Some(-1)).is_err());
        assert!(validate_revision(Some(0)).is_ok());
        let too_many: Vec<String> = (0..=MAX_SCOPE_LIST_ITEMS)
            .map(|index| format!("src/{index}.rs"))
            .collect();
        assert!(validate_scope(None, &too_many, &[], &[]).is_err());
        let long = "a".repeat(MAX_SCOPE_STRING_BYTES + 1);
        assert!(validate_scope(Some(&long), &[], &[], &[]).is_err());
        assert!(validate_scope(None, &[], &[], &["x".repeat(65)]).is_err());
    }

    #[test]
    fn insight_types_are_closed() {
        assert_eq!(
            parse_insight_type("security").expect("security"),
            InsightType::Security
        );
        for raw in INSIGHT_TYPES {
            assert!(InsightType::parse(raw).is_some(), "{raw}");
        }
        let error = parse_insight_type("vibes").expect_err("reject");
        assert!(error.contains("unknown insight_type"));
    }

    #[test]
    fn evidence_query_validates_workspace_and_caps() {
        let id = "00000000-0000-4000-8000-000000000001";
        let query = validate_evidence_query(id, Some(2), None, &[], &[], &[], Some(10))
            .expect("valid query");
        assert_eq!(query.workspace_id, id);
        assert_eq!(query.max_items, 10);
        assert!(validate_evidence_query("not-a-uuid", None, None, &[], &[], &[], None).is_err());
        assert!(validate_evidence_query(id, None, None, &[], &[], &[], Some(0)).is_err());
        assert_eq!(evidence_schema(), "coding.evidence/1");
        const {
            assert!(MAX_SOURCE_SLICE_BYTES > 0);
        }
    }

    #[test]
    fn annotation_content_and_defaults_validate() {
        let content =
            validate_annotation_content("note", "Review note", None, None, "reviewer", None)
                .expect("valid");
        assert_eq!(content.kind, AnnotationKind::Note);
        assert_eq!(content.body, "");
        assert_eq!(content.source, "api");
        assert_eq!(content.content, json!({}));

        assert!(validate_annotation_content("weird", "t", None, None, "a", None).is_err());
        assert!(validate_annotation_content("note", "   ", None, None, "a", None).is_err());
        assert!(
            validate_annotation_content(
                "note",
                &"x".repeat(MAX_ANNOTATION_TITLE_BYTES + 1),
                None,
                None,
                "a",
                None
            )
            .is_err()
        );
        assert!(
            validate_annotation_content(
                "note",
                "t",
                Some(&"x".repeat(MAX_ANNOTATION_BODY_BYTES + 1)),
                None,
                "a",
                None
            )
            .is_err()
        );
        assert!(
            validate_annotation_content("note", "t", None, Some(&json!("text")), "a", None)
                .is_err()
        );
        let big = json!({"blob": "x".repeat(MAX_ANNOTATION_CONTENT_BYTES)});
        assert!(validate_annotation_content("note", "t", None, Some(&big), "a", None).is_err());
    }

    #[test]
    fn target_shape_is_exclusive() {
        let ws = "00000000-0000-4000-8000-000000000002";
        let job = "00000000-0000-4000-8000-000000000003";
        let (kind, workspace, revision, job_id) =
            validate_target_shape("workspace_revision", Some(ws), None, None).expect("ws");
        assert_eq!(kind, AnnotationTargetKind::WorkspaceRevision);
        assert_eq!(workspace.as_deref(), Some(ws));
        assert_eq!(revision, None);
        assert_eq!(job_id, None);

        let (kind, _, _, job_id) =
            validate_target_shape("job", Some(ws), None, Some(job)).expect("job");
        assert_eq!(kind, AnnotationTargetKind::Job);
        assert_eq!(job_id.as_deref(), Some(job));

        assert!(validate_target_shape("workspace_revision", None, Some(1), None).is_err());
        assert!(validate_target_shape("workspace_revision", Some(ws), Some(1), Some(job)).is_err());
        assert!(validate_target_shape("job", Some(ws), Some(1), Some(job)).is_err());
        assert!(validate_target_shape("job", Some(ws), None, None).is_err());
        assert!(validate_target_shape("nope", Some(ws), None, None).is_err());
    }

    #[test]
    fn proposals_require_archimate_conformance() {
        let good = json!({
            "elements": [{"name": "API", "archimate_type": "application_service"}]
        });
        assert!(validate_annotation_content("proposal", "t", None, Some(&good), "a", None).is_ok());
        let bad = json!({
            "elements": [{"name": "API", "archimate_type": "made_up"}]
        });
        assert!(validate_annotation_content("proposal", "t", None, Some(&bad), "a", None).is_err());
        // Non-proposal kinds may carry any bounded object content.
        assert!(validate_annotation_content("note", "t", None, Some(&bad), "a", None).is_ok());
    }

    #[test]
    fn list_request_requires_a_target_filter() {
        let empty = ListAnnotationsRequest {
            workspace_id: None,
            revision: None,
            job_id: None,
            kind: None,
            include_superseded: false,
            include_deleted: false,
            limit: None,
        };
        assert!(validate_list_request(&empty).is_err());
        let ws = "00000000-0000-4000-8000-000000000004";
        let valid = ListAnnotationsRequest {
            workspace_id: Some(ws.to_owned()),
            revision: Some(1),
            job_id: None,
            kind: Some("proposal".to_owned()),
            include_superseded: true,
            include_deleted: false,
            limit: None,
        };
        let normalized = validate_list_request(&valid).expect("valid list");
        assert_eq!(normalized.limit, DEFAULT_ANNOTATION_LIMIT);
        assert_eq!(normalized.kind, Some(AnnotationKind::Proposal));
        let mut bad = valid;
        bad.workspace_id = None;
        assert!(validate_list_request(&bad).is_err());
    }

    #[test]
    fn supersede_and_ids_validate() {
        let id = "00000000-0000-4000-8000-000000000005";
        let req = SupersedeAnnotationRequest {
            id: id.to_owned(),
            kind: "note".to_owned(),
            title: "Replacement".to_owned(),
            body: None,
            content: None,
            author: "author".to_owned(),
            source: None,
        };
        let (validated_id, content) = validate_supersede_request(&req).expect("valid");
        assert_eq!(validated_id, id);
        assert_eq!(content.title, "Replacement");
        assert!(validate_annotation_id("bad").is_err());
    }
}
