//! Request, response and bundle contracts for the AI-boundary evidence and annotation routes.
//!
//! Every bundle is versioned (`coding.evidence/1`), bounded and deterministic. It carries
//! factual evidence (metrics, graph facts, findings, bounded source slices and citations) and
//! explicitly denies any generated prose, model verdict or generated fix.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Schema id of every evidence bundle document.
pub const EVIDENCE_SCHEMA: &str = "coding.evidence/1";
/// Default number of findings/items an evidence bundle returns.
pub const DEFAULT_EVIDENCE_ITEMS: u32 = 50;
/// Largest number of findings/items one evidence request may ask for.
pub const MAX_EVIDENCE_ITEMS: u32 = 200;
/// Largest source text one slice may carry, in bytes.
pub const MAX_SOURCE_SLICE_BYTES: usize = 4_096;
/// Largest total source text one bundle may carry, in bytes.
pub const MAX_SOURCE_TOTAL_BYTES: usize = 64 * 1024;
/// Largest number of source slices one bundle may carry.
pub const MAX_SOURCE_SLICES: usize = 100;
/// Largest number of citations one bundle may carry.
pub const MAX_EVIDENCE_CITATIONS: usize = 500;
/// Largest text kept in one finding field, in bytes.
pub const MAX_FINDING_TEXT_BYTES: usize = 1_000;
/// Largest number of scope list entries accepted on one request.
pub const MAX_SCOPE_LIST_ITEMS: usize = 100;
/// Largest length of one scope list entry, in bytes.
pub const MAX_SCOPE_STRING_BYTES: usize = 512;
/// Largest number of language filters accepted on one request.
pub const MAX_SCOPE_LANGUAGES: usize = 32;
/// Largest number of recent workspace jobs summarised by an evidence bundle.
pub const MAX_EVIDENCE_JOB_ROWS: u32 = 100;

/// Default number of annotations returned by a list request.
pub const DEFAULT_ANNOTATION_LIMIT: u32 = 50;
/// Largest number of annotations returned by one list request.
pub const MAX_ANNOTATION_LIMIT: u32 = 200;
/// Largest title accepted on an annotation, in bytes.
pub const MAX_ANNOTATION_TITLE_BYTES: usize = 200;
/// Largest body accepted on an annotation, in bytes.
pub const MAX_ANNOTATION_BODY_BYTES: usize = 20_000;
/// Largest serialized JSON content accepted on an annotation, in bytes.
pub const MAX_ANNOTATION_CONTENT_BYTES: usize = 65_536;
/// Largest author string accepted on an annotation, in bytes.
pub const MAX_ANNOTATION_AUTHOR_BYTES: usize = 200;
/// Largest source string accepted on an annotation, in bytes.
pub const MAX_ANNOTATION_SOURCE_BYTES: usize = 100;
/// Most active annotations one target (workspace revision or job) may hold.
pub const MAX_ANNOTATIONS_PER_TARGET: i64 = 500;

/// Closed list of evidence insight types.
pub const INSIGHT_TYPES: &[&str] = &[
    "architecture",
    "security",
    "performance",
    "maintainability",
    "quality",
    "testing",
];

/// One supported evidence insight kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InsightType {
    /// Structural architecture facts, dependency edges and architecture rule results.
    Architecture,
    /// In-process deterministic security rule findings over the bounded workspace scope.
    Security,
    /// Static complexity hotspots and historical workspace job durations.
    Performance,
    /// Graph analyses: cycles, coupling, dead-code candidates and boundary violations.
    Maintainability,
    /// Persisted quality scores plus deterministic duplication and test-history signals.
    Quality,
    /// Test run history, failures, flaky statistics and failed test cases.
    Testing,
}

impl InsightType {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Architecture => "architecture",
            Self::Security => "security",
            Self::Performance => "performance",
            Self::Maintainability => "maintainability",
            Self::Quality => "quality",
            Self::Testing => "testing",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "architecture" => Self::Architecture,
            "security" => Self::Security,
            "performance" => Self::Performance,
            "maintainability" => Self::Maintainability,
            "quality" => Self::Quality,
            "testing" => Self::Testing,
            _ => return None,
        })
    }
}

/// Closed list of annotation target kinds.
pub const ANNOTATION_TARGET_KINDS: &[&str] = &["workspace_revision", "job"];
/// Closed list of annotation kinds.
pub const ANNOTATION_KINDS: &[&str] = &["note", "review", "proposal", "evidence"];
/// Closed list of annotation lifecycle statuses.
pub const ANNOTATION_STATUSES: &[&str] = &["active", "superseded", "deleted"];

/// What an annotation is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationTargetKind {
    /// A pinned workspace revision (or the workspace's current revision when omitted).
    WorkspaceRevision,
    /// A job row owned by the tenant.
    Job,
}

impl AnnotationTargetKind {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceRevision => "workspace_revision",
            Self::Job => "job",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "workspace_revision" => Self::WorkspaceRevision,
            "job" => Self::Job,
            _ => return None,
        })
    }
}

/// The intent recorded by an annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationKind {
    /// A free-form note.
    Note,
    /// A review observation recorded by a person or external session.
    Review,
    /// A proposed classification; `ArchiMate` proposals must conform to the schema.
    Proposal,
    /// A pointer to or summary of an evidence bundle.
    Evidence,
}

impl AnnotationKind {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Review => "review",
            Self::Proposal => "proposal",
            Self::Evidence => "evidence",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "note" => Self::Note,
            "review" => Self::Review,
            "proposal" => Self::Proposal,
            "evidence" => Self::Evidence,
            _ => return None,
        })
    }
}

/// Scope selection shared by every evidence request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EvidenceScopeView {
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter (lowercase language names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

/// Request body of `POST /api/evidence/insights`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceInsightsRequest {
    /// Tenant-owned workspace id (UUID).
    pub workspace_id: String,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Insight type: `architecture`, `security`, `performance`, `maintainability`, `quality`
    /// or `testing`.
    pub insight_type: String,
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Maximum findings returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Request body of `POST /api/evidence/bug_hunt`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBugHuntRequest {
    /// Tenant-owned workspace id (UUID).
    pub workspace_id: String,
    /// Optional hunt job id; omitted selects the latest succeeded hunt job for the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Maximum findings returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Request body of `POST /api/evidence/test_failure`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceTestFailureRequest {
    /// Tenant-owned workspace id (UUID).
    pub workspace_id: String,
    /// Optional test/check job id whose result is parsed for failures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Maximum findings/items returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Request body of `POST /api/evidence/architecture_classification`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceArchitectureClassificationRequest {
    /// Tenant-owned workspace id (UUID).
    pub workspace_id: String,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Maximum structural facts returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Request body of `POST /api/evidence/similarity`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSimilarityRequest {
    /// Tenant-owned workspace id (UUID).
    pub workspace_id: String,
    /// Optional workspace revision pin; omitted reads the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Optional relative path prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Relative include globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Relative exclude globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional language filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Maximum duplication clusters/findings returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Explicit AI-boundary declaration carried by every bundle.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // reason: schema exposes four explicit false boundary flags.
pub struct AiBoundary {
    /// Always `false`: the service generated no prose.
    pub generated_prose: bool,
    /// Always `false`: the service made no model verdict.
    pub model_verdict: bool,
    /// Always `false`: the service generated no fix or patch.
    pub generated_fix: bool,
    /// Always `false`: the bundle was assembled without an external model call.
    pub external_model_call: bool,
    /// Human-readable statement of what this bundle does and does not contain.
    pub statement: String,
}

impl AiBoundary {
    /// Build the declaration with a bundle-specific statement.
    #[must_use]
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            generated_prose: false,
            model_verdict: false,
            generated_fix: false,
            external_model_call: false,
            statement: statement.into(),
        }
    }
}

/// Availability of one evidence signal. A missing/degraded signal is never fabricated.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignalStatus {
    /// Stable signal name.
    pub signal: String,
    /// `available`, `missing` or `degraded`.
    pub status: String,
    /// Why the signal is missing or degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Structured facts about the signal.
    #[serde(default)]
    pub details: Value,
}

/// One finding in an evidence bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EvidenceFinding {
    /// Deterministic finding id (`f-0001`, ...) assigned after sorting.
    pub id: String,
    /// Which deterministic source produced the finding.
    pub source: String,
    /// Stable rule id.
    pub rule_id: String,
    /// Category label.
    pub category: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// Short deterministic title.
    pub title: String,
    /// Deterministic statement of the fact.
    pub message: String,
    /// Workspace-relative path when the finding is anchored to a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// 1-based start line when anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    /// 1-based end line when anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Bounded evidence text carried by the finding itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Source-specific structured facts.
    #[serde(default)]
    pub details: Value,
}

/// One bounded source slice with its exact file and inclusive line range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SourceSlice {
    /// Workspace-relative file path.
    pub path: String,
    /// 1-based inclusive start line.
    pub start_line: u32,
    /// 1-based inclusive end line.
    pub end_line: u32,
    /// Exact text of the inclusive line range, truncated only at a char boundary when the
    /// per-slice byte cap applies.
    pub text: String,
    /// UTF-8 byte length of `text`.
    pub bytes: usize,
    /// True when the slice text was truncated at the per-slice cap.
    pub truncated: bool,
}

/// One citation tying a fact to a workspace revision, file range, job or table row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
pub struct EvidenceCitation {
    /// `workspace_revision`, `file_range`, `job` or `table_row`.
    pub kind: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision the bundle was assembled from.
    pub revision: i64,
    /// Workspace-relative path for `file_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// 1-based inclusive start line for `file_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    /// 1-based inclusive end line for `file_range`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Job id the fact came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Test run id the fact came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Table name for a `table_row` citation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// Row id for a `table_row` citation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_id: Option<String>,
    /// Optional note describing the cited fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Limits applied to one bundle.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EvidenceLimits {
    /// Maximum findings requested.
    pub max_items: u32,
    /// Per-slice byte cap.
    pub source_slice_bytes: usize,
    /// Total source bytes across all slices.
    pub source_total_bytes: usize,
    /// Maximum number of source slices.
    pub max_slices: usize,
}

/// The versioned evidence bundle document returned by every `/api/evidence/*` route.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EvidenceBundle {
    /// Schema id (`coding.evidence/1`).
    pub schema: String,
    /// Bundle family: `insights`, `bug_hunt`, `test_failure`, `architecture_classification`
    /// or `similarity`.
    pub bundle: String,
    /// Insight type for the `insights` family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insight_type: Option<String>,
    /// Workspace id.
    pub workspace_id: String,
    /// Resolved workspace revision the bundle was assembled from.
    pub revision: i64,
    /// Requested revision pin, when supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_requested: Option<i64>,
    /// Effective scope selection.
    pub scope: EvidenceScopeView,
    /// Explicit AI-boundary declaration.
    pub ai_boundary: AiBoundary,
    /// Type-specific deterministic metrics.
    pub metrics: Value,
    /// Code-graph facts (empty or `applicable: false` when not computed).
    pub graph_facts: Value,
    /// Deterministic findings, sorted and bounded by `limits.max_items`.
    pub findings: Vec<EvidenceFinding>,
    /// Bounded source slices for citations.
    pub source_slices: Vec<SourceSlice>,
    /// Citations tying facts to revisions, file ranges, jobs or table rows.
    pub citations: Vec<EvidenceCitation>,
    /// Availability of each source signal.
    pub signals: Vec<SignalStatus>,
    /// True when any cap truncated findings, slices, citations or a source report.
    pub truncated: bool,
    /// Limits applied to this bundle.
    pub limits: EvidenceLimits,
    /// SHA-256 digest of the bundle without this field.
    pub digest: String,
}

/// Request body of `POST /api/annotations/create`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAnnotationRequest {
    /// Target kind: `workspace_revision` or `job`.
    pub target_kind: String,
    /// Annotation kind: `note`, `review`, `proposal` or `evidence`.
    pub kind: String,
    /// Workspace id (required for `workspace_revision`; optional for a `job` target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Workspace revision (optional for `workspace_revision`: omitted uses the current revision;
    /// forbidden for a `job` target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Job id (required for a `job` target; forbidden for `workspace_revision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Title (1..=200 bytes).
    pub title: String,
    /// Optional body text (at most 20,000 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Optional JSON object content (at most 64 KiB; proposals must conform to `ArchiMate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    /// Author label (1..=200 bytes).
    pub author: String,
    /// Source label (default `api`, at most 100 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One stored annotation row.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Annotation {
    /// Annotation UUID.
    pub id: String,
    /// `workspace_revision` or `job`.
    pub target_kind: String,
    /// Workspace id when attached to a workspace revision or a workspace job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Workspace revision for a `workspace_revision` target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Job id for a `job` target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// `note`, `review`, `proposal` or `evidence`.
    pub kind: String,
    /// Annotation title.
    pub title: String,
    /// Annotation body.
    pub body: String,
    /// Structured JSON content object.
    pub content: Value,
    /// Author label.
    pub author: String,
    /// Source label.
    pub source: String,
    /// `active`, `superseded` or `deleted`.
    pub status: String,
    /// Annotation this row explicitly supersedes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// Annotation that explicitly superseded this row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    /// Creation timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Last lifecycle transition timestamp (RFC 3339 UTC).
    pub updated_at: String,
    /// Deletion timestamp for a soft-deleted annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

/// Request body of `POST /api/annotations/list`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListAnnotationsRequest {
    /// Filter by workspace id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Filter by workspace revision (requires `workspace_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Filter by job id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Filter by annotation kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Include superseded annotations (default false: active only).
    #[serde(default)]
    pub include_superseded: bool,
    /// Include deleted annotations (default false).
    #[serde(default)]
    pub include_deleted: bool,
    /// Maximum rows returned (default 50, range 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Response of `POST /api/annotations/list`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListAnnotationsResponse {
    /// Matching annotations, newest first.
    pub annotations: Vec<Annotation>,
    /// Limit applied to the query.
    pub limit: u32,
}

/// Request body of `POST /api/annotations/get` and `POST /api/annotations/delete`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnotationIdRequest {
    /// Annotation id (UUID).
    pub id: String,
}

/// Response of `POST /api/annotations/delete`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAnnotationResponse {
    /// Deleted annotation id.
    pub id: String,
    /// Always true when the annotation was active and is now soft-deleted.
    pub deleted: bool,
}

/// Request body of `POST /api/annotations/supersede`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SupersedeAnnotationRequest {
    /// Id of the active annotation being superseded.
    pub id: String,
    /// Kind of the replacement annotation.
    pub kind: String,
    /// Title of the replacement annotation.
    pub title: String,
    /// Optional body of the replacement annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Optional JSON object content of the replacement annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    /// Author of the replacement annotation.
    pub author: String,
    /// Optional source label of the replacement annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}
