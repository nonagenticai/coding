//! Machine-readable action catalog: every runnable capability in one typed document, served at
//! `GET /api/actions` and used to generate MCP tools and web forms.
//!
//! An entry names its group, execution target, typed binding, field descriptors and the endpoint
//! its typed request builder produces. Group modules own their entries and builders; the
//! aggregator list below is fixed so parallel feature work only fills its own module.

pub mod analyze;
pub mod annotations;
pub mod build;
pub mod ci_bridge;
pub mod contracts;
pub mod dev_container;
pub mod dev_env;
pub mod gateway;
pub mod git;
pub mod github;
pub mod jobs;
pub mod packages;
pub mod projects;
pub mod quality;
pub mod security;
pub mod sessions;
pub mod testing;
pub mod workspace;

use serde::{Deserialize, Serialize};

pub use build::{ActionError, ActionRequest, Endpoint};

/// Version of the catalog JSON contract.
pub const CATALOG_VERSION: &str = "1";

/// The catalog's grouping, mirrored by the web console's grouped action list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionGroup {
    /// Job kinds that execute code or gates.
    Execution,
    /// Static analysis families and intelligence.
    Analysis,
    /// Security, dependency and supply-chain checks.
    Security,
    /// GitHub reads and writes.
    Github,
    /// Durable workspace reads, edits and intelligence.
    Workspace,
    /// Contract scanning.
    Contracts,
    /// Test execution, history and orchestration.
    Testing,
    /// Quality scoring and trends.
    Quality,
    /// Interactive workspace sandbox sessions.
    Sessions,
    /// Package and system-dependency operations.
    Packages,
    /// Evidence bundles and annotations that carry no model call.
    Annotations,
    /// Tenant-scoped project groups of workspace repositories.
    Projects,
    /// Dev-environment definition and resolution.
    DevEnv,
}

impl ActionGroup {
    /// Every action group, in declaration order (the closed set `CODING_MCP_TOOLS` accepts).
    pub const ALL: [Self; 13] = [
        Self::Execution,
        Self::Analysis,
        Self::Security,
        Self::Github,
        Self::Workspace,
        Self::Contracts,
        Self::Testing,
        Self::Quality,
        Self::Sessions,
        Self::Packages,
        Self::Annotations,
        Self::Projects,
        Self::DevEnv,
    ];

    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Execution => "execution",
            Self::Analysis => "analysis",
            Self::Security => "security",
            Self::Github => "github",
            Self::Workspace => "workspace",
            Self::Contracts => "contracts",
            Self::Testing => "testing",
            Self::Quality => "quality",
            Self::Sessions => "sessions",
            Self::Packages => "packages",
            Self::Annotations => "annotations",
            Self::Projects => "projects",
            Self::DevEnv => "dev_env",
        }
    }
}

/// How an action is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTarget {
    /// Creates an asynchronous coding job.
    Job,
    /// Calls the GitHub gateway.
    Github,
    /// Calls a durable workspace route.
    Workspace,
    /// Runs against an interactive workspace session.
    Session,
}

impl ExecutionTarget {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Job => "job",
            Self::Github => "github",
            Self::Workspace => "workspace",
            Self::Session => "session",
        }
    }
}

/// The value shape of one form field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    /// A single-line string.
    String,
    /// A multi-line text block (comment body, commit message).
    Text,
    /// One of a closed list of strings.
    Enum,
    /// A whole number.
    Integer,
    /// A boolean toggle.
    Boolean,
    /// A list of strings.
    List,
    /// A relative path inside a source tree or workspace.
    Path,
    /// A git ref (branch, tag or commit).
    Ref,
    /// A GitHub `owner/name` repository identifier.
    Repo,
    /// A workspace id or alias-named source selection.
    Source,
    /// A file path in a workspace.
    File,
    /// A symbol name or fully qualified symbol.
    Symbol,
    /// A code snippet to validate.
    Snippet,
    /// A list of workspace edit operations (typed [`crate::workspace::EditOp`] objects).
    Edits,
    /// A list of named sources for multi-source jobs (typed [`crate::domain::NamedSource`] objects).
    NamedSources,
    /// A list of test case outcome objects (`{name, status, duration_ms?, message?}`).
    TestCases,
}

impl FieldKind {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Text => "text",
            Self::Enum => "enum",
            Self::Integer => "integer",
            Self::Boolean => "boolean",
            Self::List => "list",
            Self::Path => "path",
            Self::Ref => "ref",
            Self::Repo => "repo",
            Self::Source => "source",
            Self::File => "file",
            Self::Symbol => "symbol",
            Self::Snippet => "snippet",
            Self::Edits => "edits",
            Self::NamedSources => "named_sources",
            Self::TestCases => "test_cases",
        }
    }
}

/// Numeric and length bounds on a field value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FieldLimits {
    /// Smallest accepted integer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    /// Largest accepted integer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// Longest accepted string, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    /// Fewest accepted list items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_items: Option<usize>,
    /// Most accepted list items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    /// Optional regular-expression shape hint shown to clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<&'static str>,
}

impl FieldLimits {
    /// Limits with an inclusive integer range.
    #[must_use]
    pub fn range(min: i64, max: i64) -> Self {
        Self {
            min: Some(min),
            max: Some(max),
            ..Self::default()
        }
    }
}

/// One typed form field on an action.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldDescriptor {
    /// Request field name.
    pub name: &'static str,
    /// Short label for forms.
    pub title: &'static str,
    /// Help text for forms and MCP tool descriptions.
    pub description: &'static str,
    /// Value shape.
    pub kind: FieldKind,
    /// Allowed values when `kind` is [`FieldKind::Enum`] (or list item kind is enum).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<&'static str>,
    /// Whether the field must be present.
    pub required: bool,
    /// Default applied when the field is omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    /// Bounds enforced by the catalog validator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<FieldLimits>,
    /// Item kind when `kind` is [`FieldKind::List`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_kind: Option<FieldKind>,
}

impl FieldDescriptor {
    /// Build a field of any kind.
    #[must_use]
    pub fn new(
        name: &'static str,
        title: &'static str,
        description: &'static str,
        kind: FieldKind,
    ) -> Self {
        Self {
            name,
            title,
            description,
            kind,
            enum_values: Vec::new(),
            required: false,
            default: None,
            limits: None,
            item_kind: None,
        }
    }

    /// Mark the field required.
    #[must_use]
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// Set a JSON default value.
    #[must_use]
    pub fn default_value(mut self, value: serde_json::Value) -> Self {
        self.default = Some(value);
        self
    }

    /// Set the closed enum values.
    #[must_use]
    pub fn enum_values(mut self, values: &[&'static str]) -> Self {
        self.enum_values = values.to_vec();
        self
    }

    /// Set numeric/length limits.
    #[must_use]
    pub fn limits(mut self, limits: FieldLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Set the list item kind.
    #[must_use]
    pub fn item_kind(mut self, kind: FieldKind) -> Self {
        self.item_kind = Some(kind);
        self
    }

    /// Shorthand for a required string field.
    #[must_use]
    pub fn string(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::String)
    }

    /// Shorthand for a multi-line text field.
    #[must_use]
    pub fn text(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::Text)
    }

    /// Shorthand for a closed enum field.
    #[must_use]
    pub fn choice(
        name: &'static str,
        title: &'static str,
        description: &'static str,
        values: &[&'static str],
    ) -> Self {
        Self::new(name, title, description, FieldKind::Enum).enum_values(values)
    }

    /// Shorthand for a list-of-strings field.
    #[must_use]
    pub fn list(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::List).item_kind(FieldKind::String)
    }

    /// Shorthand for a boolean field.
    #[must_use]
    pub fn boolean(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::Boolean)
    }

    /// Shorthand for an integer field.
    #[must_use]
    pub fn integer(
        name: &'static str,
        title: &'static str,
        description: &'static str,
        min: i64,
        max: i64,
    ) -> Self {
        Self::new(name, title, description, FieldKind::Integer).limits(FieldLimits::range(min, max))
    }

    /// Shorthand for a source selection field.
    #[must_use]
    pub fn source(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::Source)
    }

    /// Shorthand for a workspace path field.
    #[must_use]
    pub fn path(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::Path)
    }

    /// Shorthand for a repository field.
    #[must_use]
    pub fn repo(name: &'static str, title: &'static str, description: &'static str) -> Self {
        Self::new(name, title, description, FieldKind::Repo)
    }
}

/// The typed operation an action maps to. Every variant resolves to a real handler; the
/// catalog's completeness tests compare these bindings against the domain enums and handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "surface", content = "operation", rename_all = "snake_case")]
pub enum ActionBinding {
    /// One accepted job kind.
    Job(crate::domain::JobKind),
    /// One analysis family, submitted as an `analyze` job.
    Analyze(crate::domain::AnalyzeFamily),
    /// One legacy `github` job operation.
    Github(crate::domain::GithubOperation),
    /// One typed GitHub gateway operation.
    Gateway(crate::github_gateway::GithubOp),
    /// One workspace route or edit operation.
    Workspace(WorkspaceAction),
    /// One interactive workspace-session operation.
    Session(SessionAction),
    /// A typed action against a static-path service route not covered by the surfaces above.
    Route {
        /// HTTP method of the route.
        method: &'static str,
        /// Static route path.
        path: &'static str,
    },
}

/// One durable-workspace operation or edit-op family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceAction {
    /// `POST /api/workspaces` (create a workspace from a source).
    Create,
    /// `POST /api/workspaces/status`.
    Status,
    /// `POST /api/workspaces/tree`.
    Tree,
    /// `POST /api/workspaces/read`.
    Read,
    /// `POST /api/workspaces/blob`.
    Blob,
    /// `POST /api/workspaces/search`.
    Search,
    /// `POST /api/workspaces/apply` (batch edit operations).
    Apply,
    /// `POST /api/workspaces/import` (GitHub import).
    Import,
    /// `POST /api/workspaces/list`.
    List,
    /// `POST /api/workspaces/delete`.
    Delete,
    /// `POST /api/workspaces/restore`.
    Restore,
    /// `POST /api/workspaces/revisions`.
    Revisions,
    /// `POST /api/workspaces/checkpoint`.
    Checkpoint,
    /// `POST /api/workspaces/diff`.
    Diff,
    /// `POST /api/workspaces/symbols`.
    Symbols,
    /// `POST /api/workspaces/graph`.
    Graph,
    /// `POST /api/workspaces/architecture`.
    Architecture,
    /// `POST /api/workspaces/diagrams`.
    Diagrams,
    /// `POST /api/workspaces/traceability`.
    Traceability,
    /// `POST /api/workspaces/impact`.
    Impact,
    /// A `write` edit operation for `/api/workspaces/apply`.
    OpWrite,
    /// An `edit` anchor replacement for `/api/workspaces/apply`.
    OpEdit,
    /// A strict unified `patch` for `/api/workspaces/apply`.
    OpPatch,
    /// A `mkdir` operation for `/api/workspaces/apply`.
    OpMkdir,
    /// A `delete` operation for `/api/workspaces/apply`.
    OpDelete,
    /// A `move` operation for `/api/workspaces/apply`.
    OpMove,
    /// A `copy` operation for `/api/workspaces/apply`.
    OpCopy,
}

impl WorkspaceAction {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Status => "status",
            Self::Tree => "tree",
            Self::Read => "read",
            Self::Blob => "blob",
            Self::Search => "search",
            Self::Apply => "apply",
            Self::Import => "import",
            Self::List => "list",
            Self::Delete => "delete",
            Self::Restore => "restore",
            Self::Revisions => "revisions",
            Self::Checkpoint => "checkpoint",
            Self::Diff => "diff",
            Self::Symbols => "symbols",
            Self::Graph => "graph",
            Self::Architecture => "architecture",
            Self::Diagrams => "diagrams",
            Self::Traceability => "traceability",
            Self::Impact => "impact",
            Self::OpWrite => "op_write",
            Self::OpEdit => "op_edit",
            Self::OpPatch => "op_patch",
            Self::OpMkdir => "op_mkdir",
            Self::OpDelete => "op_delete",
            Self::OpMove => "op_move",
            Self::OpCopy => "op_copy",
        }
    }

    /// The HTTP endpoint this operation executes against.
    #[must_use]
    pub fn endpoint(self) -> Endpoint {
        let path = match self {
            Self::Create => "/api/workspaces",
            Self::Status => "/api/workspaces/status",
            Self::Tree => "/api/workspaces/tree",
            Self::Read => "/api/workspaces/read",
            Self::Blob => "/api/workspaces/blob",
            Self::Search => "/api/workspaces/search",
            Self::Apply
            | Self::OpWrite
            | Self::OpEdit
            | Self::OpPatch
            | Self::OpMkdir
            | Self::OpDelete
            | Self::OpMove
            | Self::OpCopy => "/api/workspaces/apply",
            Self::Import => "/api/workspaces/import",
            Self::List => "/api/workspaces/list",
            Self::Delete => "/api/workspaces/delete",
            Self::Restore => "/api/workspaces/restore",
            Self::Revisions => "/api/workspaces/revisions",
            Self::Checkpoint => "/api/workspaces/checkpoint",
            Self::Diff => "/api/workspaces/diff",
            Self::Symbols => "/api/workspaces/symbols",
            Self::Graph => "/api/workspaces/graph",
            Self::Architecture => "/api/workspaces/architecture",
            Self::Diagrams => "/api/workspaces/diagrams",
            Self::Traceability => "/api/workspaces/traceability",
            Self::Impact => "/api/workspaces/impact",
        };
        Endpoint {
            method: "POST",
            path,
        }
    }

    /// Whether this action mutates the workspace.
    #[must_use]
    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::OpWrite
                | Self::OpEdit
                | Self::OpPatch
                | Self::OpMkdir
                | Self::OpDelete
                | Self::OpMove
                | Self::OpCopy
                | Self::Checkpoint
                | Self::Restore
                | Self::Delete
        )
    }
}

/// One interactive workspace-session operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAction {
    /// Open a TTL-bounded session for a workspace revision.
    Open,
    /// Read session status and remaining TTL.
    Status,
    /// Execute a bounded command inside the session.
    Exec,
    /// List services started in the session.
    ServicesList,
    /// Start a service in the session.
    ServiceStart,
    /// Stop a service in the session.
    ServiceStop,
    /// Probe a service's port inside the session.
    ServiceProbe,
    /// Close the session and verify teardown.
    Close,
}

impl SessionAction {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Status => "status",
            Self::Exec => "exec",
            Self::ServicesList => "services_list",
            Self::ServiceStart => "service_start",
            Self::ServiceStop => "service_stop",
            Self::ServiceProbe => "service_probe",
            Self::Close => "close",
        }
    }
}

/// The typed request builder attached to an entry: field values in, an HTTP request out.
pub type ActionBuilder =
    fn(&serde_json::Map<String, serde_json::Value>) -> Result<ActionRequest, ActionError>;

/// One catalog entry.
#[derive(Debug, Clone, Serialize)]
pub struct ActionEntry {
    /// Stable dotted identifier (`job.test`, `workspace.apply`, `github.pulls_create`).
    pub id: String,
    /// Catalog group.
    pub group: ActionGroup,
    /// Short human title for UI and MCP tool titles.
    pub title: String,
    /// What the action does and what it does not prove.
    pub description: String,
    /// Execution target.
    pub target: ExecutionTarget,
    /// Typed operation binding.
    pub binding: ActionBinding,
    /// Whether the action needs a repository/workspace target.
    pub requires_repo: bool,
    /// Whether the action needs a source tree.
    pub requires_source: bool,
    /// Whether the action writes to a workspace, repository or external system.
    pub destructive: bool,
    /// The endpoint the builder produces.
    pub endpoint: Endpoint,
    /// Typed form fields.
    pub fields: Vec<FieldDescriptor>,
    /// Typed request builder (omitted from the JSON document).
    #[serde(skip_serializing)]
    pub build: ActionBuilder,
}

impl ActionEntry {
    /// Start an entry with its typed binding, endpoint and builder; flags default to false.
    #[allow(clippy::too_many_arguments)] // reason: one constructor mirrors the entry's identity.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        group: ActionGroup,
        title: impl Into<String>,
        description: impl Into<String>,
        target: ExecutionTarget,
        binding: ActionBinding,
        endpoint: Endpoint,
        build: ActionBuilder,
    ) -> Self {
        Self {
            id: id.into(),
            group,
            title: title.into(),
            description: description.into(),
            target,
            binding,
            requires_repo: false,
            requires_source: false,
            destructive: false,
            endpoint,
            fields: Vec::new(),
            build,
        }
    }

    /// Mark the action as requiring a repository.
    #[must_use]
    pub fn requires_repo(mut self) -> Self {
        self.requires_repo = true;
        self
    }

    /// Mark the action as requiring a source tree.
    #[must_use]
    pub fn requires_source(mut self) -> Self {
        self.requires_source = true;
        self
    }

    /// Mark the action as destructive/writing.
    #[must_use]
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self
    }

    /// Set the typed form fields.
    #[must_use]
    pub fn fields(mut self, fields: Vec<FieldDescriptor>) -> Self {
        self.fields = fields;
        self
    }

    /// Validate `raw` field values against the descriptors and run the entry's typed builder.
    ///
    /// # Errors
    ///
    /// An [`ActionError`] naming the first unknown field, missing required field, type mismatch,
    /// limit violation or builder failure.
    pub fn build_request(
        &self,
        raw: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<ActionRequest, ActionError> {
        let values = build::validate_fields(self, raw)?;
        (self.build)(&values)
    }
}

/// The complete catalog document.
#[derive(Debug, Clone, Serialize)]
pub struct ActionCatalog {
    /// Contract version.
    pub version: &'static str,
    /// Every action, in group order.
    pub actions: Vec<ActionEntry>,
}

/// Assemble the catalog from every group module.
#[must_use]
pub fn catalog() -> ActionCatalog {
    let mut actions = Vec::new();
    actions.extend(jobs::entries());
    actions.extend(analyze::entries());
    actions.extend(security::entries());
    actions.extend(github::entries());
    actions.extend(gateway::entries());
    actions.extend(git::entries());
    actions.extend(workspace::entries());
    actions.extend(contracts::entries());
    actions.extend(testing::entries());
    actions.extend(quality::entries());
    actions.extend(sessions::entries());
    actions.extend(packages::entries());
    actions.extend(annotations::entries());
    actions.extend(projects::entries());
    actions.extend(dev_env::entries());
    actions.extend(dev_container::entries());
    actions.extend(ci_bridge::entries());
    ActionCatalog {
        version: CATALOG_VERSION,
        actions,
    }
}

/// Find one action by id.
#[must_use]
pub fn find(id: &str) -> Option<ActionEntry> {
    catalog().actions.into_iter().find(|entry| entry.id == id)
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;
    use crate::domain::{AnalyzeFamily, GithubOperation, JobKind};

    /// Job kinds whose Wave 1 implementation and catalog entry have not landed yet.
    /// `dev_env_build` is an internal kind enqueued by dev-env resolution; it is intentionally
    /// absent from the public action catalog.
    const PENDING_JOB_KINDS: &[JobKind] = &[JobKind::DevEnvBuild];

    #[test]
    fn every_accepted_job_kind_has_a_catalog_entry() {
        let catalog = catalog();
        let bound: Vec<JobKind> = catalog
            .actions
            .iter()
            .filter_map(|entry| match entry.binding {
                ActionBinding::Job(kind) => Some(kind),
                _ => None,
            })
            .collect();
        for kind in all_job_kinds() {
            if kind == JobKind::ParityPerf {
                assert!(
                    !bound.contains(&kind),
                    "unsupported kind parity_perf must not be catalogued"
                );
                continue;
            }
            if PENDING_JOB_KINDS.contains(&kind) {
                continue;
            }
            assert!(
                bound.contains(&kind),
                "JobKind::{kind:?} has no catalog entry"
            );
        }
    }

    #[test]
    fn every_analysis_family_has_a_catalog_entry() {
        let catalog = catalog();
        let bound: Vec<AnalyzeFamily> = catalog
            .actions
            .iter()
            .filter_map(|entry| match entry.binding {
                ActionBinding::Analyze(family) => Some(family),
                _ => None,
            })
            .collect();
        for family in all_analyze_families() {
            assert!(
                bound.contains(&family),
                "AnalyzeFamily::{family:?} has no catalog entry"
            );
        }
    }

    #[test]
    fn clean_code_action_builds_the_five_clean_code_families() {
        let entry = find("analyze.clean_code").expect("analyze.clean_code action");
        let built = entry
            .build_request(&object(json!({
                "source": {"kind": "workspace", "id": "ws-1"},
                "path_prefix": "src",
                "report": "artifact",
                "max_files": 50,
                "max_parameters": 6,
                "coverage_pct": 80,
                "threshold_lines_bp": 8000,
                "applied": "[{\"path\":\"migrations/0001.sql\",\"checksum\":\"abc\"}]"
            })))
            .expect("clean-code action builds");
        assert_eq!(built.path, "/api/jobs");
        let parsed: crate::domain::CreateJobRequest =
            serde_json::from_value(built.body).expect("job body");
        assert_eq!(parsed.kind, JobKind::Analyze);
        let analyze = parsed.input.analyze.expect("analyze spec");
        assert_eq!(
            analyze.families,
            vec![
                AnalyzeFamily::Duplication,
                AnalyzeFamily::Design,
                AnalyzeFamily::Documentation,
                AnalyzeFamily::DataArchitecture,
                AnalyzeFamily::Tests,
            ]
        );
        assert_eq!(analyze.scope.path_prefix.as_deref(), Some("src"));
        assert_eq!(
            analyze.duplication.report,
            crate::domain::DuplicationReportMode::Artifact
        );
        assert_eq!(analyze.documentation.max_files, Some(50));
        assert_eq!(analyze.design.max_parameters, Some(6));
        let coverage = analyze.tests.coverage.expect("tests coverage input");
        assert_eq!(coverage.coverage_pct, Some(80));
        assert_eq!(analyze.tests.thresholds.lines_bp, Some(8000));
        assert_eq!(analyze.data_architecture.applied.len(), 1);
        assert_eq!(
            analyze.data_architecture.applied[0].path,
            "migrations/0001.sql"
        );
    }

    #[test]
    fn every_github_operation_and_gateway_op_has_a_catalog_entry() {
        let catalog = catalog();
        let legacy: Vec<GithubOperation> = catalog
            .actions
            .iter()
            .filter_map(|entry| match entry.binding {
                ActionBinding::Github(op) => Some(op),
                _ => None,
            })
            .collect();
        for op in all_github_operations() {
            assert!(
                legacy.contains(&op),
                "GithubOperation::{op:?} has no catalog entry"
            );
        }
        let gateway: Vec<crate::github_gateway::GithubOp> = catalog
            .actions
            .iter()
            .filter_map(|entry| match entry.binding {
                ActionBinding::Gateway(op) => Some(op),
                _ => None,
            })
            .collect();
        for op in crate::github_gateway::ALL_OPS {
            assert!(
                gateway.contains(&op),
                "GithubOp::{} has no catalog entry",
                op.as_str()
            );
        }
    }

    #[test]
    fn every_workspace_action_has_a_catalog_entry() {
        let catalog = catalog();
        let workspace: Vec<WorkspaceAction> = catalog
            .actions
            .iter()
            .filter_map(|entry| match entry.binding {
                ActionBinding::Workspace(action) => Some(action),
                _ => None,
            })
            .collect();
        for action in all_workspace_actions() {
            assert!(
                workspace.contains(&action),
                "WorkspaceAction::{action:?} has no catalog entry"
            );
        }
    }

    #[test]
    fn ids_are_unique_and_endpoints_match_their_bindings() {
        let catalog = catalog();
        let mut seen = std::collections::BTreeSet::new();
        for entry in &catalog.actions {
            assert!(seen.insert(entry.id.clone()), "duplicate id {}", entry.id);
            let expected_target = match entry.binding {
                ActionBinding::Job(_) | ActionBinding::Analyze(_) | ActionBinding::Github(_) => {
                    ExecutionTarget::Job
                }
                ActionBinding::Gateway(_) => ExecutionTarget::Github,
                ActionBinding::Workspace(_) => ExecutionTarget::Workspace,
                ActionBinding::Session(_) => ExecutionTarget::Session,
                ActionBinding::Route { .. } => entry.target,
            };
            assert_eq!(
                entry.target, expected_target,
                "{} target disagrees with its binding",
                entry.id
            );
            if let ActionBinding::Workspace(action) = entry.binding {
                assert_eq!(entry.endpoint, action.endpoint(), "{}", entry.id);
            }
            if let ActionBinding::Gateway(_) = entry.binding {
                assert_eq!(entry.endpoint.path, "/api/github", "{}", entry.id);
            }
            assert_eq!(entry.endpoint.method, "POST", "{}", entry.id);
            for field in &entry.fields {
                if field.kind == FieldKind::Enum {
                    assert!(
                        !field.enum_values.is_empty(),
                        "{} enum field {} has no values",
                        entry.id,
                        field.name
                    );
                }
                if field.required {
                    assert!(
                        field.default.is_none(),
                        "{} required field {} must not carry a default",
                        entry.id,
                        field.name
                    );
                }
            }
        }
    }

    #[test]
    fn every_entry_builder_produces_its_declared_endpoint() {
        let catalog = catalog();
        for entry in &catalog.actions {
            let values = sample_values(entry);
            let request = entry
                .build_request(&values)
                .unwrap_or_else(|error| panic!("{} builder failed: {error}", entry.id));
            assert_eq!(
                request.method, entry.endpoint.method,
                "{} method mismatch",
                entry.id
            );
            assert_eq!(
                request.path, entry.endpoint.path,
                "{} path mismatch",
                entry.id
            );
            if let ActionBinding::Job(kind) = entry.binding {
                let parsed: crate::domain::CreateJobRequest =
                    serde_json::from_value(request.body.clone()).unwrap_or_else(|error| {
                        panic!("{} body is not a CreateJobRequest: {error}", entry.id)
                    });
                assert_eq!(parsed.kind, kind, "{} kind mismatch", entry.id);
            }
        }
    }

    #[test]
    fn every_endpoint_is_a_registered_openapi_route() {
        let spec = crate::openapi();
        for entry in catalog().actions {
            let Some(item) = spec.paths.paths.get(entry.endpoint.path) else {
                panic!(
                    "{} endpoint {} is not in the OpenAPI document",
                    entry.id, entry.endpoint.path
                );
            };
            let registered = match entry.endpoint.method {
                "GET" => item.get.is_some(),
                "POST" => item.post.is_some(),
                "PUT" => item.put.is_some(),
                "PATCH" => item.patch.is_some(),
                "DELETE" => item.delete.is_some(),
                other => panic!("{} has unsupported method {other}", entry.id),
            };
            assert!(
                registered,
                "{} {} {} is not a registered route",
                entry.id, entry.endpoint.method, entry.endpoint.path
            );
        }
    }

    fn sample_values(entry: &ActionEntry) -> Map<String, Value> {
        let mut values = Map::new();
        for field in &entry.fields {
            if !field.required {
                continue;
            }
            if field.kind == FieldKind::Text {
                let text = match field.name {
                    "changes" => "[]",
                    "inputs" | "schema" => "{}",
                    "behaviour" => {
                        r#"{"cases":[{"name":"c1"}],"sides":{"target":{"kind":"cli","start":["true"]}}}"#
                    }
                    "diagrams" => r#"[{"kind":"class"}]"#,
                    "snippets" => r#"[{"name":"a","language":"rust","code":"fn a() {}"}]"#,
                    _ => "example",
                };
                values.insert(field.name.to_owned(), json!(text));
                continue;
            }
            let value = match field.kind {
                FieldKind::String | FieldKind::Text | FieldKind::Path | FieldKind::Ref => {
                    json!("example")
                }
                FieldKind::File => json!("src/lib.rs"),
                FieldKind::Symbol => json!("example"),
                FieldKind::Snippet => json!("fn main() {}"),
                FieldKind::Repo => json!("owner/repo"),
                FieldKind::Enum => json!(
                    field
                        .enum_values
                        .first()
                        .copied()
                        .expect("enum field has a value")
                ),
                FieldKind::Integer => json!(field.limits.as_ref().and_then(|l| l.min).unwrap_or(1)),
                FieldKind::Boolean => json!(false),
                FieldKind::List | FieldKind::Edits => {
                    if field
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.min_items)
                        .is_some_and(|min| min > 0)
                    {
                        json!(["example"])
                    } else {
                        json!([])
                    }
                }
                FieldKind::TestCases => {
                    if field
                        .limits
                        .as_ref()
                        .and_then(|limits| limits.min_items)
                        .is_some_and(|min| min > 0)
                    {
                        json!([{"name": "example", "status": "passed"}])
                    } else {
                        json!([])
                    }
                }
                FieldKind::Source => json!({"kind": "workspace", "id": "ws-example"}),
                FieldKind::NamedSources => json!([
                    {
                        "name": "target",
                        "profile": "rust",
                        "source": {"kind": "workspace", "id": "ws-example"}
                    },
                    {
                        "name": "origin",
                        "profile": "rust",
                        "source": {"kind": "workspace", "id": "ws-origin"}
                    }
                ]),
            };
            values.insert(field.name.to_owned(), value);
        }
        if entry.id == "job.image_scan" {
            values.insert("image".to_owned(), json!("ghcr.io/example/image:1"));
        }
        if entry.id == "workspace.import" {
            values.insert("repo".to_owned(), json!("owner/repo"));
        }
        if entry.id == "job.ci_wait" {
            values.insert("pr".to_owned(), json!(1));
        }
        if entry.id == "validation.snippet" {
            values.insert("language".to_owned(), json!("rust"));
        }
        values
    }

    #[allow(dead_code)]
    fn exhaustive_job_kind(kind: JobKind) -> usize {
        match kind {
            JobKind::Test => 0,
            JobKind::Lint => 1,
            JobKind::Build => 2,
            JobKind::Check => 3,
            JobKind::Command => 4,
            JobKind::Evaluate => 5,
            JobKind::Format => 6,
            JobKind::Lock => 7,
            JobKind::Analyze => 8,
            JobKind::Scan => 9,
            JobKind::Sbom => 10,
            JobKind::SbomVulns => 11,
            JobKind::ImageScan => 12,
            JobKind::GithubOp => 13,
            JobKind::Github => 14,
            JobKind::DependencyUpgrade => 15,
            JobKind::CrateMap => 16,
            JobKind::RepoCreate => 17,
            JobKind::ParityOpenapi => 18,
            JobKind::ParitySchema => 19,
            JobKind::ParityBehaviour => 20,
            JobKind::ParityPerf => 21,
            JobKind::RepoTree => 22,
            JobKind::RepoFile => 23,
            JobKind::Graph => 24,
            JobKind::Diagram => 25,
            JobKind::Architecture => 26,
            JobKind::Traceability => 27,
            JobKind::Impact => 28,
            JobKind::Redundancy => 29,
            JobKind::Contract => 30,
            JobKind::CiWait => 31,
            JobKind::Hunt => 32,
            JobKind::ClosureAudit => 33,
            JobKind::DevEnvBuild => 34,
        }
    }

    fn all_job_kinds() -> Vec<JobKind> {
        let mut kinds: Vec<JobKind> = Vec::new();
        for candidate in [
            JobKind::Test,
            JobKind::Lint,
            JobKind::Build,
            JobKind::Check,
            JobKind::Command,
            JobKind::Evaluate,
            JobKind::Format,
            JobKind::Lock,
            JobKind::Analyze,
            JobKind::Scan,
            JobKind::Sbom,
            JobKind::SbomVulns,
            JobKind::ImageScan,
            JobKind::GithubOp,
            JobKind::Github,
            JobKind::DependencyUpgrade,
            JobKind::CrateMap,
            JobKind::RepoCreate,
            JobKind::ParityOpenapi,
            JobKind::ParitySchema,
            JobKind::ParityBehaviour,
            JobKind::ParityPerf,
            JobKind::RepoTree,
            JobKind::RepoFile,
            JobKind::Graph,
            JobKind::Diagram,
            JobKind::Architecture,
            JobKind::Traceability,
            JobKind::Impact,
            JobKind::Redundancy,
            JobKind::Contract,
            JobKind::CiWait,
            JobKind::Hunt,
            JobKind::ClosureAudit,
            JobKind::DevEnvBuild,
        ] {
            let _ = exhaustive_job_kind(candidate);
            if !kinds.contains(&candidate) {
                kinds.push(candidate);
            }
        }
        kinds
    }

    fn all_analyze_families() -> Vec<AnalyzeFamily> {
        vec![
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Dependency,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Design,
            AnalyzeFamily::Tests,
            AnalyzeFamily::DataArchitecture,
        ]
    }

    fn all_github_operations() -> Vec<GithubOperation> {
        vec![
            GithubOperation::PrState,
            GithubOperation::PrChecks,
            GithubOperation::PrFiles,
            GithubOperation::PrComments,
            GithubOperation::Issue,
            GithubOperation::IssueComments,
            GithubOperation::Branch,
            GithubOperation::Compare,
            GithubOperation::PrComment,
            GithubOperation::IssueComment,
        ]
    }

    fn all_workspace_actions() -> Vec<WorkspaceAction> {
        vec![
            WorkspaceAction::Create,
            WorkspaceAction::Status,
            WorkspaceAction::Tree,
            WorkspaceAction::Read,
            WorkspaceAction::Blob,
            WorkspaceAction::Search,
            WorkspaceAction::Apply,
            WorkspaceAction::Import,
            WorkspaceAction::List,
            WorkspaceAction::Delete,
            WorkspaceAction::Restore,
            WorkspaceAction::Revisions,
            WorkspaceAction::Checkpoint,
            WorkspaceAction::Diff,
            WorkspaceAction::Symbols,
            WorkspaceAction::Graph,
            WorkspaceAction::Architecture,
            WorkspaceAction::Diagrams,
            WorkspaceAction::Traceability,
            WorkspaceAction::Impact,
            WorkspaceAction::OpWrite,
            WorkspaceAction::OpEdit,
            WorkspaceAction::OpPatch,
            WorkspaceAction::OpMkdir,
            WorkspaceAction::OpDelete,
            WorkspaceAction::OpMove,
            WorkspaceAction::OpCopy,
        ]
    }

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn all_edit_ops() -> Value {
        json!([
            {"op": "write", "path": "src/a.rs", "text": "hi"},
            {"op": "edit", "path": "src/a.rs", "old_text": "hi", "new_text": "bye"},
            {"op": "patch", "path": "src/a.rs", "diff": "--- a.rs\n+++ b.rs\n"},
            {"op": "mkdir", "path": "src/new"},
            {"op": "delete", "path": "src/b.rs"},
            {"op": "move", "from": "src/a.rs", "to": "src/c.rs"},
            {"op": "copy", "from": "src/c.rs", "to": "src/d.rs"}
        ])
    }

    #[test]
    fn edits_fields_accept_typed_edit_ops_for_every_affected_action() {
        let ops = all_edit_ops();
        let apply = find("workspace.apply").expect("workspace.apply");
        let built = apply
            .build_request(&object(json!({"id": "ws-1", "ops": ops.clone()})))
            .expect("workspace.apply accepts edit ops");
        assert_eq!(built.path, "/api/workspaces/apply");
        assert_eq!(
            built.body["ops"].as_array().expect("ops array").len(),
            7,
            "every EditOp variant validates"
        );

        let evaluate = find("job.evaluate").expect("job.evaluate");
        let built = evaluate
            .build_request(&object(json!({
                "source": {"kind": "workspace", "id": "ws-1"},
                "changes": ops.clone()
            })))
            .expect("job.evaluate accepts edit ops");
        let parsed: crate::domain::CreateJobRequest =
            serde_json::from_value(built.body).expect("job body");
        assert_eq!(parsed.kind, JobKind::Evaluate);
        assert_eq!(
            parsed.input.evaluate.expect("evaluate spec").changes.len(),
            7
        );

        let sync = find("session.sync").expect("session.sync");
        let built = sync
            .build_request(&object(json!({"id": "session-1", "changes": ops})))
            .expect("session.sync accepts edit ops");
        assert_eq!(built.path, "/api/sessions/sync");
        assert_eq!(
            built.body["changes"]
                .as_array()
                .expect("changes array")
                .len(),
            7
        );
    }

    #[test]
    fn edits_fields_reject_unknown_or_malformed_edit_ops_with_a_clear_error() {
        for (id, payload, field) in [
            (
                "workspace.apply",
                json!({"id": "ws-1", "ops": [{"op": "bogus", "path": "x"}]}),
                "ops",
            ),
            (
                "job.evaluate",
                json!({"source": {"kind": "workspace", "id": "ws-1"}, "changes": [{"op": "write"}]}),
                "changes",
            ),
            (
                "session.sync",
                json!({"id": "session-1", "changes": ["not-an-object"]}),
                "changes",
            ),
        ] {
            let entry = find(id).expect("entry");
            let error = entry
                .build_request(&object(payload))
                .expect_err("invalid edit op must be rejected");
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("{field}: invalid edit op:")),
                "{id}: unexpected error {error}"
            );
        }
    }

    #[test]
    fn list_item_limits_are_enforced() {
        let batch = find("testing.batch").expect("testing.batch");
        let too_many = Value::Array(vec![json!("t"); 17]);
        for filters in [json!([]), too_many] {
            let error = batch
                .build_request(&object(json!({
                    "source": {"kind": "workspace", "id": "ws-1"},
                    "filters": filters
                })))
                .expect_err("filters count outside 1..=16 must be rejected");
            assert!(
                error.to_string().contains("must have at"),
                "unexpected error {error}"
            );
        }
        let built = batch
            .build_request(&object(json!({
                "source": {"kind": "workspace", "id": "ws-1"},
                "filters": ["a", "b"]
            })))
            .expect("valid batch");
        assert_eq!(built.body["filters"], json!(["a", "b"]));

        let record = find("testing.history_record").expect("testing.history_record");
        let cases: Vec<Value> = (0..501)
            .map(|index| json!({"name": format!("case_{index}"), "status": "passed"}))
            .collect();
        let error = record
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "cases": Value::Array(cases)
            })))
            .expect_err("over 500 cases must be rejected");
        assert!(error.to_string().contains("at most 500 items"));
    }

    #[test]
    fn analysis_scope_globs_cap_at_64() {
        let globs: Vec<String> = (0..65).map(|index| format!("src/{index}/**")).collect();
        for id in ["job.analyze", "analyze.structure", "job.graph"] {
            let entry = find(id).expect("entry");
            let mut fields = json!({
                "source": {"kind": "inline", "files": []},
                "include": globs
            });
            if id == "job.analyze" {
                fields["families"] = json!([]);
            }
            let error = entry
                .build_request(&object(fields))
                .expect_err("over 64 include globs must be rejected");
            assert!(
                error.to_string().contains("at most 64 items"),
                "{id}: unexpected error {error}"
            );
        }
    }

    #[test]
    fn history_record_cases_must_be_typed_objects() {
        let entry = find("testing.history_record").expect("testing.history_record");
        let built = entry
            .build_request(&object(json!({
                "workspace_id": "ws-1",
                "cases": [
                    {"name": "suite::passes", "status": "passed", "duration_ms": 5},
                    {"name": "suite::fails", "status": "failed", "message": "boom"}
                ]
            })))
            .expect("typed cases are accepted");
        assert_eq!(built.body["cases"].as_array().expect("cases").len(), 2);

        for cases in [
            json!(["not-an-object"]),
            json!([{"name": "x"}]),
            json!([{"name": "x", "status": "unknown"}]),
            json!([{"name": "x", "status": "passed", "extra": 1}]),
            json!([{"name": "dup", "status": "passed"}, {"name": "dup", "status": "failed"}]),
        ] {
            let error = entry
                .build_request(&object(json!({
                    "workspace_id": "ws-1",
                    "cases": cases
                })))
                .expect_err("malformed case objects must be rejected");
            assert!(
                error.to_string().starts_with("cases:"),
                "unexpected error {error}"
            );
        }
    }

    #[test]
    fn workspace_import_accepts_upload_without_repo() {
        let import = find("workspace.import").expect("workspace.import");
        let built = import
            .build_request(&object(json!({"id": "ws-1", "upload_id": "src-1"})))
            .expect("upload import needs no repo");
        assert_eq!(built.body["from"], json!({"kind": "upload", "id": "src-1"}));
        let error = import
            .build_request(&object(json!({"id": "ws-1"})))
            .expect_err("neither upload_id nor repo must be rejected");
        assert!(
            error.to_string().contains("repo"),
            "unexpected error {error}"
        );
    }

    #[test]
    fn webhooks_receive_route_is_registered_but_not_catalogued() {
        assert!(find("webhooks.github.receive").is_none());
        let spec = crate::openapi();
        assert!(
            spec.paths
                .paths
                .get("/api/webhooks/github")
                .and_then(|item| item.post.as_ref())
                .is_some(),
            "POST /api/webhooks/github must stay registered"
        );
    }
}
