//! Catalog entries for every durable-workspace route and edit operation
//! (`POST /api/workspaces*`).
//!
//! Every entry binds one [`WorkspaceAction`], describes the route's typed fields with their real
//! bounds, and builds the route's request body from the typed route or edit structs.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, ExecutionTarget, FieldDescriptor,
    FieldKind, FieldLimits, WorkspaceAction,
};
use crate::domain::Source;
use crate::intelligence::traceability::AnchorInput;
use crate::routes::workspaces::{
    ApplyRequest, CheckpointWorkspaceRequest, CreateWorkspaceRequest, DeleteWorkspaceRequest,
    ImportSource, ImportWorkspaceRequest, ListWorkspacesRequest, RestoreWorkspaceRequest,
    RevisionsRequest, WorkspaceFrom,
};
use crate::workspace::EditOp;

const ANALYSES: &[&str] = &["cycles", "coupling", "routes", "dead_code", "boundaries"];

// ─────────────────────────────────────────────────────────────────────────────
// Local typed request bodies mirroring the non-Serialize route request structs.
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct IdBody {
    id: String,
}

#[derive(Debug, Serialize)]
struct TreeBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ReadBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
}

#[derive(Debug, Serialize)]
struct BlobBody {
    id: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
}

#[derive(Debug, Serialize)]
struct SearchBody {
    id: String,
    pattern: String,
    regex: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_sensitive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_results: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct DiffBody {
    id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SymbolsBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
}

#[derive(Debug, Serialize)]
struct GraphBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    languages: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    analyses: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ArchitectureBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    languages: Vec<String>,
}

/// One diagram request item inside the JSON `diagrams` field.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiagramItem {
    kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    formats: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DiagramsBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    languages: Vec<String>,
    diagrams: Vec<DiagramItem>,
}

#[derive(Debug, Serialize)]
struct TraceabilityBody {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    languages: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    anchors: Vec<AnchorInput>,
}

#[derive(Debug, Serialize)]
struct ImpactBody {
    id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    include_workspace_diff: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    languages: Vec<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Field descriptors
// ─────────────────────────────────────────────────────────────────────────────

fn id() -> FieldDescriptor {
    FieldDescriptor::string(
        "id",
        "Workspace",
        "Workspace id returned by workspace creation or list; tenant-scoped.",
    )
    .required()
}

fn expected_revision() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_revision",
        "Expected revision",
        "Refuse a stale workspace with revision_conflict when the current revision differs.",
        0,
        i64::MAX,
    )
}

fn historical_revision_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "revision",
        "Revision",
        "Historical revision number to read instead of the current tree; omit for the current tree",
        0,
        i64::MAX,
    )
}

fn file_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::new(name, title, description, FieldKind::File)
        .limits(build::string_limits(512))
}

fn path_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::path(name, title, description).limits(build::string_limits(512))
}

fn list_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::list(name, title, description)
}

fn file_list_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::new(name, title, description, FieldKind::List).item_kind(FieldKind::File)
}

fn path_prefix_field() -> FieldDescriptor {
    path_field(
        "path_prefix",
        "Path prefix",
        "Restrict to files under this relative directory prefix.",
    )
}

fn include_field() -> FieldDescriptor {
    list_field(
        "include",
        "Include globs",
        "Keep only paths matching these globs.",
    )
}

fn exclude_field() -> FieldDescriptor {
    list_field(
        "exclude",
        "Exclude globs",
        "Skip paths matching these globs.",
    )
}

fn languages_field() -> FieldDescriptor {
    list_field(
        "languages",
        "Languages",
        "Restrict analysis to these language names.",
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Source translation (catalog Source -> route WorkspaceFrom / ImportSource)
// ─────────────────────────────────────────────────────────────────────────────

enum ResolvedSource {
    Upload { id: String },
    Git { repo: String, git_ref: String },
}

fn resolve_source(source: Source) -> Result<ResolvedSource, ActionError> {
    match source {
        Source::Upload { id, .. } => Ok(ResolvedSource::Upload { id }),
        Source::Git {
            url,
            git_ref,
            token,
            ..
        } => {
            if token.is_some() {
                return Err(ActionError::field(
                    "source",
                    "token must not be set; the service uses its own GitHub App installation token",
                ));
            }
            Ok(ResolvedSource::Git {
                repo: github_repo(&url)?,
                git_ref,
            })
        }
        Source::Workspace { .. } | Source::Inline { .. } => Err(ActionError::field(
            "source",
            "must be an upload {kind:\"upload\",id} or a GitHub git source {kind:\"git\",url,ref}",
        )),
    }
}

fn github_repo(identifier: &str) -> Result<String, ActionError> {
    let trimmed = identifier.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let path = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("git@github.com:"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))
        .unwrap_or(trimmed);
    let mut parts = path.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ActionError::field(
            "source",
            format!("{identifier:?} is not an owner/name repository or github.com URL"),
        ));
    };
    if owner.is_empty() || name.is_empty() {
        return Err(ActionError::field(
            "source",
            format!("{identifier:?} is not an owner/name repository or github.com URL"),
        ));
    }
    Ok(format!("{owner}/{name}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Builders
// ─────────────────────────────────────────────────────────────────────────────

fn finish<T: Serialize>(action: WorkspaceAction, body: &T) -> Result<ActionRequest, ActionError> {
    let endpoint = action.endpoint();
    let body = serde_json::to_value(body)
        .map_err(|error| ActionError::new(format!("serialize workspace request: {error}")))?;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn build_create(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let from = match build::source_field(values, "source")? {
        Some(source) => match resolve_source(source)? {
            ResolvedSource::Upload { id } => WorkspaceFrom::Upload { id },
            ResolvedSource::Git { repo, git_ref } => WorkspaceFrom::Git { repo, git_ref },
        },
        None => WorkspaceFrom::Empty,
    };
    let request = CreateWorkspaceRequest {
        name: build::string(values, "name"),
        from,
        read_only: build::boolean(values, "read_only").unwrap_or(false),
    };
    finish(WorkspaceAction::Create, &request)
}

fn build_status(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = IdBody {
        id: build::required_string(values, "id")?,
    };
    finish(WorkspaceAction::Status, &request)
}

fn build_tree(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = TreeBody {
        id: build::required_string(values, "id")?,
        prefix: build::string(values, "prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        after: build::string(values, "after"),
        limit: build::u32_field(values, "limit")?,
    };
    finish(WorkspaceAction::Tree, &request)
}

fn build_read(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ReadBody {
        id: build::required_string(values, "id")?,
        path: build::string(values, "path"),
        paths: build::string_list(values, "paths"),
        start_line: build::u64_field(values, "start_line")?,
        end_line: build::u64_field(values, "end_line")?,
        revision: build::i64_field(values, "revision")?,
    };
    finish(WorkspaceAction::Read, &request)
}

fn build_blob(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = BlobBody {
        id: build::required_string(values, "id")?,
        path: build::required_string(values, "path")?,
        offset: build::u64_field(values, "offset")?,
        length: build::u64_field(values, "length")?,
        revision: build::i64_field(values, "revision")?,
    };
    finish(WorkspaceAction::Blob, &request)
}

fn usize_field(values: &Map<String, Value>, key: &str) -> Result<Option<usize>, ActionError> {
    let Some(raw) = build::u64_field(values, key)? else {
        return Ok(None);
    };
    usize::try_from(raw)
        .map(Some)
        .map_err(|_| ActionError::field(key, "is out of range"))
}

fn build_search(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = SearchBody {
        id: build::required_string(values, "id")?,
        pattern: build::required_string(values, "pattern")?,
        regex: build::boolean(values, "regex").unwrap_or(false),
        case_sensitive: build::boolean(values, "case_sensitive"),
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        context_lines: usize_field(values, "context_lines")?,
        max_results: usize_field(values, "max_results")?,
        cursor: build::string(values, "cursor"),
    };
    finish(WorkspaceAction::Search, &request)
}

fn build_apply(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ApplyRequest {
        id: build::required_string(values, "id")?,
        expected_revision: build::i64_field(values, "expected_revision")?,
        ops: build::typed_list(values, "ops")?,
        job: None,
    };
    finish(WorkspaceAction::Apply, &request)
}

fn build_import(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let from = match build::string(values, "upload_id") {
        Some(id) => ImportSource::Upload { id },
        None => ImportSource::Git {
            repo: build::required_string(values, "repo")?,
            git_ref: build::string(values, "ref").unwrap_or_else(|| "main".to_owned()),
        },
    };
    let request = ImportWorkspaceRequest {
        id: build::required_string(values, "id")?,
        from,
        prefix: build::string(values, "prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        replace: build::boolean(values, "replace").unwrap_or(false),
        expected_revision: build::i64_field(values, "expected_revision")?,
        read_only: build::boolean(values, "read_only").unwrap_or(false),
    };
    finish(WorkspaceAction::Import, &request)
}

fn build_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ListWorkspacesRequest {
        limit: build::u32_field(values, "limit")?,
        after: build::string(values, "after"),
    };
    finish(WorkspaceAction::List, &request)
}

fn build_delete(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = DeleteWorkspaceRequest {
        id: build::required_string(values, "id")?,
    };
    finish(WorkspaceAction::Delete, &request)
}

fn build_restore(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = RestoreWorkspaceRequest {
        id: build::required_string(values, "id")?,
        paths: build::string_list(values, "paths"),
        expected_revision: build::i64_field(values, "expected_revision")?,
        revision: build::i64_field(values, "revision")?,
    };
    finish(WorkspaceAction::Restore, &request)
}

fn build_revisions(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = RevisionsRequest {
        id: build::required_string(values, "id")?,
        limit: build::u32_field(values, "limit")?,
        after: build::i64_field(values, "after")?,
    };
    finish(WorkspaceAction::Revisions, &request)
}

fn build_checkpoint(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = CheckpointWorkspaceRequest {
        id: build::required_string(values, "id")?,
        revision: build::i64_field(values, "revision")?,
        label: Some(build::required_string(values, "label")?),
    };
    finish(WorkspaceAction::Checkpoint, &request)
}

fn build_diff(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = DiffBody {
        id: build::required_string(values, "id")?,
        paths: build::string_list(values, "paths"),
    };
    finish(WorkspaceAction::Diff, &request)
}

fn build_symbols(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = SymbolsBody {
        id: build::required_string(values, "id")?,
        path: build::string(values, "path"),
        paths: build::string_list(values, "paths"),
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
    };
    finish(WorkspaceAction::Symbols, &request)
}

fn build_graph(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = GraphBody {
        id: build::required_string(values, "id")?,
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
        analyses: build::string_list(values, "analyses"),
    };
    finish(WorkspaceAction::Graph, &request)
}

fn build_architecture(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ArchitectureBody {
        id: build::required_string(values, "id")?,
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
    };
    finish(WorkspaceAction::Architecture, &request)
}

fn parse_diagrams(values: &Map<String, Value>) -> Result<Vec<DiagramItem>, ActionError> {
    let raw = build::required_string(values, "diagrams")?;
    let diagrams = serde_json::from_str::<Vec<DiagramItem>>(&raw).map_err(|error| {
        ActionError::field("diagrams", format!("invalid diagram list: {error}"))
    })?;
    if diagrams.is_empty() {
        return Err(ActionError::field(
            "diagrams",
            "must name at least one diagram",
        ));
    }
    Ok(diagrams)
}

fn build_diagrams(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = DiagramsBody {
        id: build::required_string(values, "id")?,
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
        diagrams: parse_diagrams(values)?,
    };
    finish(WorkspaceAction::Diagrams, &request)
}

fn parse_anchors(values: &Map<String, Value>) -> Result<Vec<AnchorInput>, ActionError> {
    let Some(raw) = build::string(values, "anchors") else {
        return Ok(Vec::new());
    };
    serde_json::from_str::<Vec<AnchorInput>>(&raw)
        .map_err(|error| ActionError::field("anchors", format!("invalid anchor list: {error}")))
}

fn build_traceability(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = TraceabilityBody {
        id: build::required_string(values, "id")?,
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
        anchors: parse_anchors(values)?,
    };
    finish(WorkspaceAction::Traceability, &request)
}

fn build_impact(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ImpactBody {
        id: build::required_string(values, "id")?,
        paths: build::string_list(values, "paths"),
        include_workspace_diff: build::boolean(values, "include_workspace_diff").unwrap_or(true),
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
    };
    finish(WorkspaceAction::Impact, &request)
}

fn apply_single(
    action: WorkspaceAction,
    values: &Map<String, Value>,
    op: EditOp,
) -> Result<ActionRequest, ActionError> {
    let request = ApplyRequest {
        id: build::required_string(values, "id")?,
        expected_revision: build::i64_field(values, "expected_revision")?,
        ops: vec![op],
        job: None,
    };
    finish(action, &request)
}

fn build_op_write(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Write {
        path: build::required_string(values, "path")?,
        text: build::string(values, "text"),
        base64: build::string(values, "base64"),
        encoding: build::string(values, "encoding"),
        executable: build::boolean(values, "executable"),
    };
    apply_single(WorkspaceAction::OpWrite, values, op)
}

fn build_op_edit(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Edit {
        path: build::required_string(values, "path")?,
        old_text: build::required_string(values, "old_text")?,
        new_text: build::required_string(values, "new_text")?,
        replace_all: build::boolean(values, "replace_all").unwrap_or(false),
    };
    apply_single(WorkspaceAction::OpEdit, values, op)
}

fn build_op_patch(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Patch {
        path: build::required_string(values, "path")?,
        diff: build::required_string(values, "diff")?,
    };
    apply_single(WorkspaceAction::OpPatch, values, op)
}

fn build_op_mkdir(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Mkdir {
        path: build::required_string(values, "path")?,
    };
    apply_single(WorkspaceAction::OpMkdir, values, op)
}

fn build_op_delete(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Delete {
        path: build::required_string(values, "path")?,
    };
    apply_single(WorkspaceAction::OpDelete, values, op)
}

fn build_op_move(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Move {
        from: build::required_string(values, "from")?,
        to: build::required_string(values, "to")?,
    };
    apply_single(WorkspaceAction::OpMove, values, op)
}

fn build_op_copy(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let op = EditOp::Copy {
        from: build::required_string(values, "from")?,
        to: build::required_string(values, "to")?,
    };
    apply_single(WorkspaceAction::OpCopy, values, op)
}

// ─────────────────────────────────────────────────────────────────────────────
// Entries
// ─────────────────────────────────────────────────────────────────────────────

fn entry(
    action: WorkspaceAction,
    title: &str,
    description: &str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    let mut entry = ActionEntry::new(
        format!("workspace.{}", action.as_str()),
        ActionGroup::Workspace,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Workspace(action),
        action.endpoint(),
        builder,
    )
    .fields(fields);
    if action.is_mutating() {
        entry = entry.destructive();
    }
    entry
}

fn edit_op_fields(action: WorkspaceAction) -> Vec<FieldDescriptor> {
    let path =
        || file_field("path", "Path", "File path relative to the workspace root.").required();
    let from = || {
        file_field(
            "from",
            "From",
            "Existing source path relative to the workspace root.",
        )
        .required()
    };
    let to = || {
        file_field(
            "to",
            "To",
            "Destination path relative to the workspace root.",
        )
        .required()
    };
    match action {
        WorkspaceAction::OpWrite => vec![
            id(),
            path(),
            FieldDescriptor::text(
                "text",
                "Text",
                "File text; exactly one of text or base64 must be supplied.",
            ),
            FieldDescriptor::text(
                "base64",
                "Base64",
                "Base64-encoded bytes; exactly one of text or base64 must be supplied.",
            ),
            FieldDescriptor::choice(
                "encoding",
                "Encoding",
                "Encoding of base64 when set: raw base64 or gzip+base64 (the encoding a job's result.files uses).",
                &["base64", "gzip+base64"],
            ),
            FieldDescriptor::boolean("executable", "Executable", "Mark the file executable."),
            expected_revision(),
        ],
        WorkspaceAction::OpEdit => vec![
            id(),
            path(),
            FieldDescriptor::text(
                "old_text",
                "Old text",
                "Exact anchor to replace; must match exactly once unless replace_all is set.",
            )
            .required(),
            FieldDescriptor::text("new_text", "New text", "Replacement text.").required(),
            FieldDescriptor::boolean(
                "replace_all",
                "Replace all",
                "Replace every occurrence instead of requiring a single match.",
            ),
            expected_revision(),
        ],
        WorkspaceAction::OpPatch => vec![
            id(),
            path(),
            FieldDescriptor::text(
                "diff",
                "Unified diff",
                "Strict unified diff to apply to the existing text file; no fuzz.",
            )
            .required(),
            expected_revision(),
        ],
        WorkspaceAction::OpMkdir | WorkspaceAction::OpDelete => {
            vec![id(), path(), expected_revision()]
        }
        WorkspaceAction::OpMove | WorkspaceAction::OpCopy => {
            vec![id(), from(), to(), expected_revision()]
        }
        _ => Vec::new(),
    }
}

/// Every durable-workspace route and edit operation.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one catalog table of the complete workspace surface.
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            WorkspaceAction::Create,
            "Create workspace",
            "Creates a durable editable workspace from an uploaded tree, an allowlisted GitHub \
             repository (cloned with the service's GitHub App token) or an empty tree.",
            vec![
                FieldDescriptor::source(
                    "source",
                    "Source",
                    "Where the new workspace's tree comes from: an upload {kind:\"upload\",id} or \
                     a GitHub {kind:\"git\",url,ref} (url is owner/name or a github.com URL; must \
                     be on the source allowlist). Omit for an empty workspace. No token may be set.",
                ),
                FieldDescriptor::string(
                    "name",
                    "Name",
                    "Optional workspace name, 1..=200 characters after trimming.",
                )
                .limits(build::string_limits(200)),
                FieldDescriptor::boolean(
                    "read_only",
                    "Read-only root",
                    "Mark the workspace's whole-tree root read-only; later mutations under it are \
                     refused with path_protected.",
                )
                .default_value(json!(false)),
            ],
            build_create,
        ),
        entry(
            WorkspaceAction::Status,
            "Workspace status",
            "Reads a workspace's metadata, revision and protected roots.",
            vec![id()],
            build_status,
        ),
        entry(
            WorkspaceAction::Tree,
            "List workspace files",
            "Lists a workspace's files with prefix and glob filters and a keyset cursor.",
            vec![
                id(),
                path_field(
                    "prefix",
                    "Prefix",
                    "Restrict entries to paths under this relative directory prefix.",
                ),
                include_field(),
                exclude_field(),
                path_field(
                    "after",
                    "After",
                    "Return entries with a path strictly greater than this cursor (the previous page's next).",
                ),
                FieldDescriptor::integer(
                    "limit",
                    "Limit",
                    "Maximum entries to return; default 1000, at most 20000.",
                    1,
                    20_000,
                ),
            ],
            build_tree,
        ),
        entry(
            WorkspaceAction::Read,
            "Read workspace files",
            "Reads one file (optionally a line range) or up to 16 files from a workspace.",
            vec![
                id(),
                file_field("path", "Path", "One file to read."),
                file_list_field(
                    "paths",
                    "Paths",
                    "Several files to read in one response (at most 16); mutually exclusive with path.",
                )
                .limits(FieldLimits {
                    max_items: Some(16),
                    ..FieldLimits::default()
                }),
                FieldDescriptor::integer(
                    "start_line",
                    "Start line",
                    "First line to return, 1-based (single-file form only).",
                    1,
                    i64::MAX,
                ),
                FieldDescriptor::integer(
                    "end_line",
                    "End line",
                    "Last line to return, 1-based inclusive (single-file form only).",
                    1,
                    i64::MAX,
                ),
                historical_revision_field(),
            ],
            build_read,
        ),
        entry(
            WorkspaceAction::Blob,
            "Read workspace file bytes",
            "Reads a base64 byte range of one workspace file for binaries and large files.",
            vec![
                id(),
                file_field(
                    "path",
                    "Path",
                    "File path relative to the workspace root.",
                )
                .required(),
                FieldDescriptor::integer(
                    "offset",
                    "Offset",
                    "Byte offset to start from; default 0.",
                    0,
                    i64::MAX,
                ),
                FieldDescriptor::integer(
                    "length",
                    "Length",
                    "Bytes to return; default 64 KiB, at most the 32 MiB file cap. Continue at next_offset while truncated.",
                    1,
                    i64::try_from(crate::limits::MAX_FILE_BYTES_USIZE).unwrap_or(i64::MAX),
                ),
                historical_revision_field(),
            ],
            build_blob,
        ),
        entry(
            WorkspaceAction::Search,
            "Search workspace",
            "Searches all of a workspace's text files for a literal or regular expression. When complete is false, pass next_cursor as cursor to continue.",
            vec![
                id(),
                FieldDescriptor::string(
                    "pattern",
                    "Pattern",
                    "Literal text to find, or a regular expression when regex is true.",
                )
                .required()
                .limits(build::string_limits(4_096)),
                FieldDescriptor::boolean(
                    "regex",
                    "Regular expression",
                    "Treat pattern as a regular expression.",
                )
                .default_value(json!(false)),
                FieldDescriptor::boolean(
                    "case_sensitive",
                    "Case sensitive",
                    "Case-sensitive match; default true.",
                )
                .default_value(json!(true)),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                FieldDescriptor::integer(
                    "context_lines",
                    "Context lines",
                    "Lines before and after each hit (0..=20); above 5, lower max_results.",
                    0,
                    20,
                ),
                FieldDescriptor::integer(
                    "max_results",
                    "Max results",
                    "Maximum hits to return (1..=500).",
                    1,
                    500,
                ),
                FieldDescriptor::string(
                    "cursor",
                    "Cursor",
                    "next_cursor of an incomplete result, to continue the same search.",
                ),
            ],
            build_search,
        ),
        entry(
            WorkspaceAction::Apply,
            "Apply edit operations",
            "Applies a batch of edit operations atomically and advances the workspace revision.",
            vec![
                id(),
                expected_revision(),
                FieldDescriptor::new(
                    "ops",
                    "Edit operations",
                    "Edit operations tagged by op: write, edit, patch, mkdir, delete, move or copy (at most 200).",
                    FieldKind::Edits,
                )
                .required()
                .limits(FieldLimits {
                    max_items: Some(200),
                    ..FieldLimits::default()
                }),
            ],
            build_apply,
        ),
        entry(
            WorkspaceAction::Import,
            "Import into workspace",
            "Imports an uploaded tree (upload_id) or an allowlisted GitHub repository (repo/ref, \
             cloned with the service's GitHub App token) into an existing workspace, optionally \
             under a destination prefix.",
            vec![
                id(),
                FieldDescriptor::repo(
                    "repo",
                    "Repository",
                    "Repository owner/name on github.com; cloned through the GitHub App and must be on the source allowlist. Required unless upload_id is set.",
                )
                .limits(build::string_limits(140)),
                FieldDescriptor::new(
                    "ref",
                    "Ref",
                    "Branch, tag or commit to import (default main).",
                    FieldKind::Ref,
                )
                .default_value(json!("main"))
                .limits(build::string_limits(255)),
                FieldDescriptor::string(
                    "upload_id",
                    "Upload id",
                    "Uploaded source id from POST /api/sources; when set, the import uses that archive instead of repo/ref.",
                ),
                path_field(
                    "prefix",
                    "Prefix",
                    "Destination directory for imported files (for example sources/billing); omitted means the root.",
                ),
                include_field(),
                exclude_field(),
                FieldDescriptor::boolean(
                    "replace",
                    "Replace",
                    "Overwrite existing files at colliding paths instead of skipping them.",
                )
                .default_value(json!(false)),
                expected_revision(),
                FieldDescriptor::boolean(
                    "read_only",
                    "Read-only root",
                    "Mark the imported root read-only; later mutations under it are refused with path_protected.",
                )
                .default_value(json!(false)),
            ],
            build_import,
        ),
        entry(
            WorkspaceAction::List,
            "List workspaces",
            "Lists the tenant's workspaces in id order.",
            vec![
                FieldDescriptor::integer(
                    "limit",
                    "Limit",
                    "Maximum workspaces to return; default 50, at most 200.",
                    1,
                    200,
                ),
                FieldDescriptor::string(
                    "after",
                    "After",
                    "Return workspaces with an id greater than this cursor (the previous page's next).",
                ),
            ],
            build_list,
        ),
        entry(
            WorkspaceAction::Delete,
            "Delete workspace",
            "Deletes a workspace and blobs no other workspace references.",
            vec![id()],
            build_delete,
        ),
        entry(
            WorkspaceAction::Restore,
            "Restore workspace",
            "Restores a workspace (all paths or explicit paths) to a recorded revision or its \
             creation snapshot.",
            vec![
                id(),
                file_list_field(
                    "paths",
                    "Paths",
                    "Exact paths to restore from the target snapshot; omitted or empty restores the whole tree.",
                ),
                expected_revision(),
                FieldDescriptor::integer(
                    "revision",
                    "Revision",
                    "Revision to restore to; omitted restores the creation/base snapshot (revision 0).",
                    0,
                    i64::MAX,
                ),
            ],
            build_restore,
        ),
        entry(
            WorkspaceAction::Revisions,
            "Workspace revisions",
            "Lists a workspace's immutable revision history in ascending revision order.",
            vec![
                id(),
                FieldDescriptor::integer(
                    "limit",
                    "Limit",
                    "Maximum revisions to return; default 50, at most 200.",
                    1,
                    200,
                ),
                FieldDescriptor::integer(
                    "after",
                    "After",
                    "Return revisions strictly greater than this revision cursor.",
                    0,
                    i64::MAX,
                ),
            ],
            build_revisions,
        ),
        entry(
            WorkspaceAction::Checkpoint,
            "Checkpoint workspace",
            "Labels a recorded workspace revision (default: the current revision) without moving it.",
            vec![
                id(),
                FieldDescriptor::string(
                    "label",
                    "Label",
                    "Label to attach to the revision, 1..=200 characters without control characters; the route also accepts name as an alias.",
                )
                .required()
                .limits(build::string_limits(200)),
                FieldDescriptor::integer(
                    "revision",
                    "Revision",
                    "Revision to label; omitted labels the current revision.",
                    0,
                    i64::MAX,
                ),
            ],
            build_checkpoint,
        ),
        entry(
            WorkspaceAction::Diff,
            "Diff workspace",
            "Diffs the workspace's current tree against its base snapshot.",
            vec![
                id(),
                file_list_field(
                    "paths",
                    "Paths",
                    "Restrict the diff to these exact paths; empty diffs the whole tree.",
                ),
            ],
            build_diff,
        ),
        entry(
            WorkspaceAction::Symbols,
            "Workspace symbols",
            "Outlines definitions and imports for workspace files with tree-sitter; navigation, \
             not a security verdict.",
            vec![
                id(),
                file_field("path", "Path", "One file to outline."),
                file_list_field(
                    "paths",
                    "Paths",
                    "Several files to outline; mutually exclusive with path.",
                ),
                path_prefix_field(),
                include_field(),
                exclude_field(),
            ],
            build_symbols,
        ),
        entry(
            WorkspaceAction::Graph,
            "Workspace code graph",
            "Builds the deterministic multi-language code graph (coding.graph/1) over a pinned \
             workspace snapshot with optional analyses.",
            vec![
                id(),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                languages_field(),
                FieldDescriptor::new(
                    "analyses",
                    "Graph analyses",
                    "Optional graph analyses to compute.",
                    FieldKind::List,
                )
                .item_kind(FieldKind::Enum)
                .enum_values(ANALYSES),
            ],
            build_graph,
        ),
        entry(
            WorkspaceAction::Architecture,
            "Workspace architecture",
            "Returns the architecture artifact bundle (coding.architecture/1) for a pinned \
             workspace snapshot.",
            vec![
                id(),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                languages_field(),
            ],
            build_architecture,
        ),
        entry(
            WorkspaceAction::Diagrams,
            "Workspace diagrams",
            "Generates UML/architecture diagrams (coding.diagram/1) from the workspace code graph.",
            vec![
                id(),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                languages_field(),
                FieldDescriptor::text(
                    "diagrams",
                    "Diagrams",
                    "Required for this route: JSON list of {\"kind\", \"formats\"?} entries (at least \
                     one); kind is class, package, component, sequence, er or use_case; formats are \
                     conveyor_uml, mermaid, plantuml or dot (default conveyor_uml and mermaid).",
                )
                .required()
                .limits(FieldLimits {
                    min_items: Some(1),
                    ..FieldLimits::default()
                }),
            ],
            build_diagrams,
        ),
        entry(
            WorkspaceAction::Traceability,
            "Workspace traceability",
            "Resolves BDD scenarios and caller-supplied artifact anchors to code anchors and \
             computes conformance gaps (coding.traceability/1).",
            vec![
                id(),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                languages_field(),
                FieldDescriptor::text(
                    "anchors",
                    "Anchors",
                    "JSON list of AnchorInput objects {id, kind?, paths?, symbols?, routes?, tests?, verify?}.",
                ),
            ],
            build_traceability,
        ),
        entry(
            WorkspaceAction::Impact,
            "Workspace impact",
            "Reports code elements affected by changed workspace paths or the workspace diff \
             (coding.impact/1).",
            vec![
                id(),
                file_list_field(
                    "paths",
                    "Changed paths",
                    "Changed paths relative to the workspace root.",
                ),
                FieldDescriptor::boolean(
                    "include_workspace_diff",
                    "Include workspace diff",
                    "Include the workspace's current diff against its base snapshot; default true.",
                )
                .default_value(json!(true)),
                path_prefix_field(),
                include_field(),
                exclude_field(),
                languages_field(),
            ],
            build_impact,
        ),
        entry(
            WorkspaceAction::OpWrite,
            "Write file",
            "Writes one edit operation that creates or replaces a file in a workspace at a pinned \
             expected_revision.",
            edit_op_fields(WorkspaceAction::OpWrite),
            build_op_write,
        ),
        entry(
            WorkspaceAction::OpEdit,
            "Edit file anchor",
            "Writes one edit operation that replaces an exact text anchor in a workspace file at \
             a pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpEdit),
            build_op_edit,
        ),
        entry(
            WorkspaceAction::OpPatch,
            "Patch file",
            "Writes one edit operation that applies a strict unified diff to a workspace file at \
             a pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpPatch),
            build_op_patch,
        ),
        entry(
            WorkspaceAction::OpMkdir,
            "Make directory",
            "Writes one edit operation that validates a directory path (directories are implicit \
             in file paths) at a pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpMkdir),
            build_op_mkdir,
        ),
        entry(
            WorkspaceAction::OpDelete,
            "Delete path",
            "Writes one edit operation that deletes a file or every file beneath a directory \
             prefix at a pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpDelete),
            build_op_delete,
        ),
        entry(
            WorkspaceAction::OpMove,
            "Move path",
            "Writes one edit operation that moves a file or directory prefix to a new path at a \
             pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpMove),
            build_op_move,
        ),
        entry(
            WorkspaceAction::OpCopy,
            "Copy path",
            "Writes one edit operation that copies a file or directory prefix to a new path at a \
             pinned expected_revision.",
            edit_op_fields(WorkspaceAction::OpCopy),
            build_op_copy,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn sample(entry: &ActionEntry) -> Map<String, Value> {
        let mut values = Map::new();
        for field in &entry.fields {
            if !field.required {
                continue;
            }
            let value = match field.kind {
                FieldKind::Text if field.name == "diagrams" => {
                    json!(r#"[{"kind":"class"}]"#)
                }
                FieldKind::String | FieldKind::Text | FieldKind::Path | FieldKind::Ref => {
                    json!("example")
                }
                FieldKind::File => json!("src/lib.rs"),
                FieldKind::Repo => json!("owner/repo"),
                FieldKind::Enum => json!(
                    field
                        .enum_values
                        .first()
                        .copied()
                        .expect("enum field has values")
                ),
                FieldKind::Integer => {
                    json!(
                        field
                            .limits
                            .as_ref()
                            .and_then(|limits| limits.min)
                            .unwrap_or(1)
                    )
                }
                FieldKind::Boolean => json!(false),
                FieldKind::List
                | FieldKind::Edits
                | FieldKind::NamedSources
                | FieldKind::TestCases => json!([]),
                FieldKind::Source => json!({"kind": "workspace", "id": "ws-example"}),
                FieldKind::Symbol => json!("example"),
                FieldKind::Snippet => json!("fn main() {}"),
            };
            values.insert(field.name.to_owned(), value);
        }
        if entry.id == "workspace.import" {
            values.insert("repo".to_owned(), json!("owner/repo"));
        }
        values
    }

    #[test]
    fn every_workspace_entry_builds_its_declared_endpoint() {
        let entries = entries();
        assert_eq!(entries.len(), 27);
        for entry in &entries {
            let values = sample(entry);
            let request = entry
                .build_request(&values)
                .unwrap_or_else(|error| panic!("{} builder failed: {error}", entry.id));
            let ActionBinding::Workspace(action) = entry.binding else {
                panic!("{} is not bound to a workspace action", entry.id);
            };
            let endpoint = action.endpoint();
            assert_eq!(request.method, endpoint.method, "{}", entry.id);
            assert_eq!(request.path, endpoint.path, "{}", entry.id);
        }
    }

    #[test]
    fn create_and_import_translate_the_source_into_from() {
        let create = crate::action_catalog::find("workspace.create").expect("entry");
        let built = create
            .build_request(&json!({}).as_object().expect("object").clone())
            .expect("build");
        assert_eq!(built.body["from"], json!({"kind": "empty"}));

        let built = create
            .build_request(
                &json!({"source": {"kind": "upload", "id": "src-1"}})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert_eq!(built.body["from"], json!({"kind": "upload", "id": "src-1"}));

        let built = create
            .build_request(
                &json!({
                    "source": {
                        "kind": "git",
                        "url": "https://github.com/acme/app.git",
                        "ref": "dev"
                    }
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        assert_eq!(
            built.body["from"],
            json!({"kind": "git", "repo": "acme/app", "ref": "dev"})
        );

        let import = crate::action_catalog::find("workspace.import").expect("entry");
        let built = import
            .build_request(
                &json!({"id": "ws-1", "repo": "acme/app"})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert_eq!(
            built.body["from"],
            json!({"kind": "git", "repo": "acme/app", "ref": "main"})
        );
    }

    #[test]
    fn edit_ops_build_one_typed_apply_request() {
        let write = crate::action_catalog::find("workspace.op_write").expect("entry");
        let built = write
            .build_request(
                &json!({
                    "id": "ws-1",
                    "path": "src/lib.rs",
                    "text": "hello",
                    "expected_revision": 2
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        assert_eq!(built.path, "/api/workspaces/apply");
        let parsed: ApplyRequest = serde_json::from_value(built.body).expect("apply body");
        assert_eq!(parsed.id, "ws-1");
        assert_eq!(parsed.expected_revision, Some(2));
        assert_eq!(parsed.ops.len(), 1);
        match &parsed.ops[0] {
            EditOp::Write { path, text, .. } => {
                assert_eq!(path, "src/lib.rs");
                assert_eq!(text.as_deref(), Some("hello"));
            }
            other => panic!("expected a write op, got {other:?}"),
        }

        let apply = crate::action_catalog::find("workspace.apply").expect("entry");
        let built = apply
            .build_request(
                &json!({"id": "ws-1", "ops": []})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        let parsed: ApplyRequest = serde_json::from_value(built.body).expect("apply body");
        assert!(parsed.ops.is_empty());
    }

    #[test]
    fn every_single_edit_op_entry_builds_its_typed_operation() {
        let cases = [
            (
                "workspace.op_write",
                json!({"id": "ws-1", "path": "src/a.rs", "text": "hi"}),
                "write",
            ),
            (
                "workspace.op_edit",
                json!({
                    "id": "ws-1",
                    "path": "src/a.rs",
                    "old_text": "hi",
                    "new_text": "bye"
                }),
                "edit",
            ),
            (
                "workspace.op_patch",
                json!({"id": "ws-1", "path": "src/a.rs", "diff": "--- a\n+++ b\n"}),
                "patch",
            ),
            (
                "workspace.op_mkdir",
                json!({"id": "ws-1", "path": "src/new"}),
                "mkdir",
            ),
            (
                "workspace.op_delete",
                json!({"id": "ws-1", "path": "src/a.rs"}),
                "delete",
            ),
            (
                "workspace.op_move",
                json!({"id": "ws-1", "from": "src/a.rs", "to": "src/c.rs"}),
                "move",
            ),
            (
                "workspace.op_copy",
                json!({"id": "ws-1", "from": "src/c.rs", "to": "src/d.rs"}),
                "copy",
            ),
        ];
        for (id, payload, expected_op) in cases {
            let entry = crate::action_catalog::find(id).expect("entry");
            let built = entry
                .build_request(payload.as_object().expect("object"))
                .unwrap_or_else(|error| panic!("{id}: {error}"));
            assert_eq!(built.path, "/api/workspaces/apply", "{id}");
            let parsed: ApplyRequest = serde_json::from_value(built.body).expect("apply body");
            assert_eq!(parsed.ops.len(), 1, "{id}");
            let serialized = serde_json::to_value(&parsed.ops[0]).expect("serialize op");
            assert_eq!(serialized["op"], json!(expected_op), "{id}");
        }
    }

    #[test]
    fn workspace_apply_accepts_every_typed_edit_op_object() {
        let entry = crate::action_catalog::find("workspace.apply").expect("entry");
        let built = entry
            .build_request(
                &json!({
                    "id": "ws-1",
                    "ops": [
                        {"op": "write", "path": "src/a.rs", "text": "hi"},
                        {"op": "edit", "path": "src/a.rs", "old_text": "hi", "new_text": "bye"},
                        {"op": "patch", "path": "src/a.rs", "diff": "--- a\n+++ b\n"},
                        {"op": "mkdir", "path": "src/new"},
                        {"op": "delete", "path": "src/b.rs"},
                        {"op": "move", "from": "src/a.rs", "to": "src/c.rs"},
                        {"op": "copy", "from": "src/c.rs", "to": "src/d.rs"}
                    ]
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        let parsed: ApplyRequest = serde_json::from_value(built.body).expect("apply body");
        assert_eq!(parsed.ops.len(), 7);
    }

    #[test]
    fn read_and_blob_catalog_expose_optional_historical_revision() {
        for id in ["workspace.read", "workspace.blob"] {
            let entry = crate::action_catalog::find(id).expect("entry");
            let field = entry
                .fields
                .iter()
                .find(|field| field.name == "revision")
                .unwrap_or_else(|| panic!("{id} must declare revision"));
            assert_eq!(field.kind, FieldKind::Integer, "{id}");
            assert!(!field.required, "{id}");
            assert_eq!(field.title, "Revision", "{id}");
            assert_eq!(
                field.description,
                "Historical revision number to read instead of the current tree; omit for the current tree",
                "{id}"
            );
            let limits = field.limits.as_ref().expect("integer limits");
            assert_eq!(limits.min, Some(0), "{id}");
        }

        let read = crate::action_catalog::find("workspace.read").expect("entry");
        let built = read
            .build_request(
                &json!({"id": "ws-1", "path": "a.txt", "revision": 7})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert_eq!(built.body["revision"], json!(7));
        let built = read
            .build_request(
                &json!({"id": "ws-1", "path": "a.txt"})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert!(built.body.get("revision").is_none());

        let blob = crate::action_catalog::find("workspace.blob").expect("entry");
        let built = blob
            .build_request(
                &json!({"id": "ws-1", "path": "a.bin", "revision": 3})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert_eq!(built.body["revision"], json!(3));
        let built = blob
            .build_request(
                &json!({"id": "ws-1", "path": "a.bin"})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        assert!(built.body.get("revision").is_none());

        let err = blob
            .build_request(
                &json!({"id": "ws-1", "path": "a.bin", "revision": -1})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect_err("negative revision must be refused");
        assert!(err.message.starts_with("revision:"), "{err}");
    }
}
