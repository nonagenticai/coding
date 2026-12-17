//! Catalog entries for evidence bundles and annotations. Every route is a deterministic
//! AI-boundary endpoint that makes no model call.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, FieldLimits,
};
use crate::routes::annotations::engine::types::{
    ANNOTATION_KINDS, ANNOTATION_TARGET_KINDS, DEFAULT_ANNOTATION_LIMIT, DEFAULT_EVIDENCE_ITEMS,
    INSIGHT_TYPES, MAX_ANNOTATION_AUTHOR_BYTES, MAX_ANNOTATION_BODY_BYTES, MAX_ANNOTATION_LIMIT,
    MAX_ANNOTATION_SOURCE_BYTES, MAX_ANNOTATION_TITLE_BYTES, MAX_EVIDENCE_ITEMS,
    MAX_SCOPE_LANGUAGES, MAX_SCOPE_LIST_ITEMS, MAX_SCOPE_STRING_BYTES,
};

fn endpoint(path: &'static str) -> Endpoint {
    Endpoint {
        method: "POST",
        path,
    }
}

#[allow(clippy::too_many_arguments)] // reason: one route entry mirrors its endpoint contract.
fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    target: ExecutionTarget,
    path: &'static str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
    destructive: bool,
) -> ActionEntry {
    let entry = ActionEntry::new(
        id,
        ActionGroup::Annotations,
        title,
        description,
        target,
        ActionBinding::Route {
            method: "POST",
            path,
        },
        endpoint(path),
        builder,
    )
    .fields(fields)
    .requires_repo();
    if destructive {
        entry.destructive()
    } else {
        entry
    }
}

fn workspace_id_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace id",
        "Tenant-owned workspace UUID.",
    )
    .required()
    .limits(build::string_limits(64))
}

fn revision_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "revision",
        "Revision",
        "Optional workspace revision pin; omitted reads the current revision.",
        0,
        2_147_483_647,
    )
}

fn scope_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::path(
            "path_prefix",
            "Path prefix",
            "Optional relative directory prefix limiting the evidence scope.",
        )
        .limits(build::string_limits(MAX_SCOPE_STRING_BYTES)),
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Relative glob patterns to include.",
        )
        .item_kind(FieldKind::Path)
        .limits(FieldLimits {
            max_items: Some(MAX_SCOPE_LIST_ITEMS),
            max_length: Some(MAX_SCOPE_STRING_BYTES),
            ..FieldLimits::default()
        }),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Relative glob patterns to exclude.",
        )
        .item_kind(FieldKind::Path)
        .limits(FieldLimits {
            max_items: Some(MAX_SCOPE_LIST_ITEMS),
            max_length: Some(MAX_SCOPE_STRING_BYTES),
            ..FieldLimits::default()
        }),
        FieldDescriptor::list(
            "languages",
            "Languages",
            "Optional lowercase language filter.",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_SCOPE_LANGUAGES),
            max_length: Some(64),
            ..FieldLimits::default()
        }),
    ]
}

fn max_items_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "max_items",
        "Max items",
        "Maximum findings/items returned (default 50).",
        1,
        i64::from(MAX_EVIDENCE_ITEMS),
    )
    .default_value(json!(DEFAULT_EVIDENCE_ITEMS))
}

fn job_id_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "job_id",
        "Job id",
        "Optional job UUID (hunt job for bug_hunt; test/check job for test_failure).",
    )
    .limits(build::string_limits(64))
}

fn insert_opt_str(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    if let Some(value) = build::string(values, key) {
        out.insert(key.to_owned(), Value::String(value));
    }
}

fn insert_opt_i64(
    out: &mut Map<String, Value>,
    values: &Map<String, Value>,
    key: &str,
) -> Result<(), ActionError> {
    if let Some(value) = build::i64_field(values, key)? {
        out.insert(key.to_owned(), json!(value));
    }
    Ok(())
}

fn insert_opt_u32(
    out: &mut Map<String, Value>,
    values: &Map<String, Value>,
    key: &str,
) -> Result<(), ActionError> {
    if let Some(value) = build::u32_field(values, key)? {
        out.insert(key.to_owned(), json!(value));
    }
    Ok(())
}

fn insert_opt_bool(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    if let Some(value) = build::boolean(values, key) {
        out.insert(key.to_owned(), Value::Bool(value));
    }
}

fn insert_opt_list(out: &mut Map<String, Value>, values: &Map<String, Value>, key: &str) {
    if values.get(key).is_some() {
        out.insert(key.to_owned(), json!(build::string_list(values, key)));
    }
}

fn insert_scope(out: &mut Map<String, Value>, values: &Map<String, Value>) {
    insert_opt_str(out, values, "path_prefix");
    for key in ["include", "exclude", "languages"] {
        insert_opt_list(out, values, key);
    }
}

fn insert_content(out: &mut Map<String, Value>, values: &Map<String, Value>) {
    if let Some(raw) = build::string(values, "content") {
        let parsed = serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw));
        out.insert("content".to_owned(), parsed);
    }
}

fn finish(path: &'static str, body: Map<String, Value>) -> ActionRequest {
    ActionRequest {
        method: "POST",
        path,
        body: Value::Object(body),
    }
}

fn evidence_body(
    values: &Map<String, Value>,
    include_job_id: bool,
) -> Result<Map<String, Value>, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(build::required_string(values, "workspace_id")?),
    );
    if include_job_id {
        insert_opt_str(&mut body, values, "job_id");
    }
    insert_opt_i64(&mut body, values, "revision")?;
    insert_scope(&mut body, values);
    insert_opt_u32(&mut body, values, "max_items")?;
    Ok(body)
}

fn build_insights(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "workspace_id".to_owned(),
        Value::String(build::required_string(values, "workspace_id")?),
    );
    body.insert(
        "insight_type".to_owned(),
        Value::String(build::required_string(values, "insight_type")?),
    );
    insert_opt_i64(&mut body, values, "revision")?;
    insert_scope(&mut body, values);
    insert_opt_u32(&mut body, values, "max_items")?;
    Ok(finish("/api/evidence/insights", body))
}

fn build_bug_hunt(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    Ok(finish(
        "/api/evidence/bug_hunt",
        evidence_body(values, true)?,
    ))
}

fn build_test_failure(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    Ok(finish(
        "/api/evidence/test_failure",
        evidence_body(values, true)?,
    ))
}

fn build_architecture_classification(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    Ok(finish(
        "/api/evidence/architecture_classification",
        evidence_body(values, false)?,
    ))
}

fn build_similarity(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    Ok(finish(
        "/api/evidence/similarity",
        evidence_body(values, false)?,
    ))
}

fn build_annotation_create(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "target_kind".to_owned(),
        Value::String(build::required_string(values, "target_kind")?),
    );
    body.insert(
        "kind".to_owned(),
        Value::String(build::required_string(values, "kind")?),
    );
    insert_opt_str(&mut body, values, "workspace_id");
    insert_opt_i64(&mut body, values, "revision")?;
    insert_opt_str(&mut body, values, "job_id");
    body.insert(
        "title".to_owned(),
        Value::String(build::required_string(values, "title")?),
    );
    insert_opt_str(&mut body, values, "body");
    insert_content(&mut body, values);
    body.insert(
        "author".to_owned(),
        Value::String(build::required_string(values, "author")?),
    );
    insert_opt_str(&mut body, values, "source");
    Ok(finish("/api/annotations/create", body))
}

fn build_annotation_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    insert_opt_str(&mut body, values, "workspace_id");
    insert_opt_i64(&mut body, values, "revision")?;
    insert_opt_str(&mut body, values, "job_id");
    insert_opt_str(&mut body, values, "kind");
    insert_opt_bool(&mut body, values, "include_superseded");
    insert_opt_bool(&mut body, values, "include_deleted");
    insert_opt_u32(&mut body, values, "limit")?;
    Ok(finish("/api/annotations/list", body))
}

fn build_get_annotation(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    Ok(finish("/api/annotations/get", body))
}

fn build_delete_annotation(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    Ok(finish("/api/annotations/delete", body))
}

fn build_supersede(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut body = Map::new();
    body.insert(
        "id".to_owned(),
        Value::String(build::required_string(values, "id")?),
    );
    body.insert(
        "kind".to_owned(),
        Value::String(build::required_string(values, "kind")?),
    );
    body.insert(
        "title".to_owned(),
        Value::String(build::required_string(values, "title")?),
    );
    insert_opt_str(&mut body, values, "body");
    insert_content(&mut body, values);
    body.insert(
        "author".to_owned(),
        Value::String(build::required_string(values, "author")?),
    );
    insert_opt_str(&mut body, values, "source");
    Ok(finish("/api/annotations/supersede", body))
}

fn annotation_content_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string("title", "Title", "Annotation title (1..=200 bytes).")
            .required()
            .limits(build::string_limits(MAX_ANNOTATION_TITLE_BYTES)),
        FieldDescriptor::text(
            "body",
            "Body",
            "Optional annotation body (at most 20,000 bytes).",
        )
        .limits(build::string_limits(MAX_ANNOTATION_BODY_BYTES)),
        FieldDescriptor::text(
            "content",
            "Content",
            "Optional JSON object content (at most 64 KiB). Proposals must conform to the allowed \
             ArchiMate element and relationship types.",
        )
        .limits(build::string_limits(
            crate::routes::annotations::engine::types::MAX_ANNOTATION_CONTENT_BYTES,
        )),
        FieldDescriptor::string("author", "Author", "Author label (1..=200 bytes).")
            .required()
            .limits(build::string_limits(MAX_ANNOTATION_AUTHOR_BYTES)),
        FieldDescriptor::string(
            "source",
            "Source",
            "Source label (default api, at most 100 bytes).",
        )
        .limits(build::string_limits(MAX_ANNOTATION_SOURCE_BYTES)),
    ]
}

fn annotation_kind_field() -> FieldDescriptor {
    FieldDescriptor::choice(
        "kind",
        "Kind",
        "Annotation kind: note, review, proposal or evidence.",
        ANNOTATION_KINDS,
    )
    .required()
}

fn annotation_id_field() -> FieldDescriptor {
    FieldDescriptor::string("id", "Annotation id", "Annotation UUID.")
        .required()
        .limits(build::string_limits(64))
}

fn create_fields() -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::choice(
            "target_kind",
            "Target kind",
            "Target kind: workspace_revision or job.",
            ANNOTATION_TARGET_KINDS,
        )
        .required(),
        annotation_kind_field(),
        FieldDescriptor::string(
            "workspace_id",
            "Workspace id",
            "Workspace UUID (required for workspace_revision; optional for job).",
        )
        .limits(build::string_limits(64)),
        revision_field(),
        FieldDescriptor::string(
            "job_id",
            "Job id",
            "Job UUID (required for job; forbidden for workspace_revision).",
        )
        .limits(build::string_limits(64)),
    ];
    fields.extend(annotation_content_fields());
    fields
}

fn supersede_fields() -> Vec<FieldDescriptor> {
    let mut fields = vec![annotation_id_field(), annotation_kind_field()];
    fields.extend(annotation_content_fields());
    fields
}

fn list_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string("workspace_id", "Workspace id", "Filter by workspace UUID.")
            .limits(build::string_limits(64)),
        revision_field(),
        FieldDescriptor::string("job_id", "Job id", "Filter by job UUID.")
            .limits(build::string_limits(64)),
        FieldDescriptor::choice(
            "kind",
            "Kind",
            "Optional annotation kind filter.",
            ANNOTATION_KINDS,
        ),
        FieldDescriptor::boolean(
            "include_superseded",
            "Include superseded",
            "Include superseded annotations (default false).",
        ),
        FieldDescriptor::boolean(
            "include_deleted",
            "Include deleted",
            "Include soft-deleted annotations (default false).",
        ),
        FieldDescriptor::integer(
            "limit",
            "Limit",
            "Maximum rows returned (default 50).",
            1,
            i64::from(MAX_ANNOTATION_LIMIT),
        )
        .default_value(json!(DEFAULT_ANNOTATION_LIMIT)),
    ]
}

fn id_fields() -> Vec<FieldDescriptor> {
    vec![annotation_id_field()]
}

fn evidence_fields(include_job_id: bool, with_insight_type: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![workspace_id_field()];
    if with_insight_type {
        fields.push(
            FieldDescriptor::choice(
                "insight_type",
                "Insight type",
                "Insight type mapped to deterministic service data.",
                INSIGHT_TYPES,
            )
            .required(),
        );
    }
    if include_job_id {
        fields.push(job_id_field());
    }
    fields.push(revision_field());
    fields.extend(scope_fields());
    fields.push(max_items_field());
    fields
}

/// Catalog entries for every evidence and annotation route.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        route_entry(
            "evidence.insights",
            "Evidence insights bundle",
            "Assemble a bounded, versioned (coding.evidence/1) deterministic evidence bundle for \
             architecture, security, performance, maintainability, quality or testing. Contains \
             no generated prose, model verdict or generated fix; missing signals are reported \
             honestly.",
            ExecutionTarget::Workspace,
            "/api/evidence/insights",
            evidence_fields(false, true),
            build_insights,
            false,
        ),
        route_entry(
            "evidence.bug_hunt",
            "Bug-hunt evidence bundle",
            "Read a hunt job's findings (or run deterministic hunt detectors over the pinned \
             workspace revision), with bounded source slices and workspace commit-log evidence. \
             No generated fix or patch is produced.",
            ExecutionTarget::Workspace,
            "/api/evidence/bug_hunt",
            evidence_fields(true, false),
            build_bug_hunt,
            false,
        ),
        route_entry(
            "evidence.test_failure",
            "Test-failure evidence bundle",
            "Assemble parsed failures, run history, workspace base diff, flaky statistics and \
             graph impact candidates for a test failure; input only, no generated fix.",
            ExecutionTarget::Workspace,
            "/api/evidence/test_failure",
            evidence_fields(true, false),
            build_test_failure,
            false,
        ),
        route_entry(
            "evidence.architecture_classification",
            "Architecture classification evidence",
            "Return structural architecture facts plus the closed ArchiMate 3.2 layer/type \
             schema and recorded proposals. Classification proposals are recorded via the \
             annotation routes, never generated.",
            ExecutionTarget::Workspace,
            "/api/evidence/architecture_classification",
            evidence_fields(false, false),
            build_architecture_classification,
            false,
        ),
        route_entry(
            "evidence.similarity",
            "Structural similarity evidence",
            "Return structural duplication facts (exact, normalized and near clone clusters) \
             from the deterministic duplication engine; semantic clustering is left to the \
             caller.",
            ExecutionTarget::Workspace,
            "/api/evidence/similarity",
            evidence_fields(false, false),
            build_similarity,
            false,
        ),
        route_entry(
            "annotations.create",
            "Create annotation",
            "Record an append-only annotation attached to a workspace revision or a job. \
             Proposal content must conform to the allowed ArchiMate element and relationship \
             types; no model call is made.",
            ExecutionTarget::Workspace,
            "/api/annotations/create",
            create_fields(),
            build_annotation_create,
            true,
        ),
        route_entry(
            "annotations.list",
            "List annotations",
            "List annotations filtered by workspace, revision, job and kind, newest first.",
            ExecutionTarget::Workspace,
            "/api/annotations/list",
            list_fields(),
            build_annotation_list,
            false,
        ),
        route_entry(
            "annotations.get",
            "Get annotation",
            "Read one non-deleted annotation by id.",
            ExecutionTarget::Workspace,
            "/api/annotations/get",
            id_fields(),
            build_get_annotation,
            false,
        ),
        route_entry(
            "annotations.delete",
            "Delete annotation",
            "Soft-delete an active annotation; a superseded annotation is refused with 409 \
             rather than overwritten.",
            ExecutionTarget::Workspace,
            "/api/annotations/delete",
            id_fields(),
            build_delete_annotation,
            true,
        ),
        route_entry(
            "annotations.supersede",
            "Supersede annotation",
            "Explicitly supersede an active annotation with a new annotation row; the old row \
             is marked superseded and points to the replacement. Proposals must conform to the \
             ArchiMate schema.",
            ExecutionTarget::Workspace,
            "/api/annotations/supersede",
            supersede_fields(),
            build_supersede,
            true,
        ),
    ]
}
