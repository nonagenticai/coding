//! Catalog entries for workspace git, PR validation, webhooks, CI wait and the parity gateway
//! operations added by the git/GitHub wave.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind,
};
use crate::ci_wait::CiWaitSpec;
use crate::domain::JobKind;
use crate::github_gateway::{GithubOp, GithubRequest};

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};
const GATEWAY_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/github",
};
const GIT_STATUS_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/status",
};
const GIT_DIFF_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/diff",
};
const GIT_COMMIT_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/commit",
};
const GIT_RESTORE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/restore",
};
const GIT_BRANCH_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/branch",
};
const GIT_PUSH_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/push",
};
const GIT_FETCH_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/fetch",
};
const GIT_MERGE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/merge",
};
const GIT_REBASE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/rebase",
};
const GIT_CONTINUE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/continue",
};
const GIT_ABORT_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/git/abort",
};
const PR_VALIDATION_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/validation/pr",
};
const WEBHOOK_LIST_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/webhooks/list",
};

fn workspace_id() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace id",
        "Tenant-owned workspace id from POST /api/workspaces.",
    )
    .required()
    .limits(build::string_limits(64))
}

fn optional_branch() -> FieldDescriptor {
    FieldDescriptor::new(
        "branch",
        "Branch",
        "Workspace branch name; omitted uses the current branch.",
        FieldKind::Ref,
    )
    .limits(build::string_limits(255))
}

fn expected_revision() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_revision",
        "Expected revision",
        "Optimistic concurrency guard: the workspace must still be at this revision.",
        0,
        i64::MAX,
    )
}

fn optional_ref(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::new(name, title, description, FieldKind::Ref).limits(build::string_limits(255))
}

fn optional_path() -> FieldDescriptor {
    FieldDescriptor::path(
        "path",
        "Path",
        "Repository-relative file or directory path; empty is the repository root.",
    )
    .limits(build::string_limits(512))
}

fn optional_query() -> FieldDescriptor {
    FieldDescriptor::string(
        "query",
        "Query",
        "Free-text GitHub code search query scoped to the repository.",
    )
    .limits(build::string_limits(256))
}

fn sha_field(required: bool) -> FieldDescriptor {
    let mut field = FieldDescriptor::new(
        "sha",
        "SHA or ref",
        "Commit sha, tag or branch ref.",
        FieldKind::Ref,
    )
    .limits(build::string_limits(255));
    if required {
        field = field.required();
    }
    field
}

fn page_field() -> FieldDescriptor {
    FieldDescriptor::integer("page", "Page", "1-based page number.", 1, 10_000)
}

fn per_page_field() -> FieldDescriptor {
    FieldDescriptor::integer("per_page", "Per page", "Items per page (1..=100).", 1, 100)
}

fn github_request(
    op: GithubOp,
    values: &Map<String, Value>,
    extra: impl FnOnce(&mut Map<String, Value>) -> Result<(), ActionError>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert("op".to_owned(), json!(op.as_str()));
    if let Some(repo) = build::string(values, "repo") {
        map.insert("repo".to_owned(), json!(repo));
    }
    if let Some(sha) = build::string(values, "sha") {
        map.insert("sha".to_owned(), json!(sha));
    }
    if let Some(git_ref) = build::string(values, "ref") {
        map.insert("ref".to_owned(), json!(git_ref));
    }
    if let Some(path) = build::string(values, "path") {
        map.insert("path".to_owned(), json!(path));
    }
    if let Some(query) = build::string(values, "query") {
        map.insert("query".to_owned(), json!(query));
    }
    if let Some(pull_number) = build::u32_field(values, "pull_number")? {
        map.insert("pull_number".to_owned(), json!(pull_number));
    }
    if let Some(page) = build::u32_field(values, "page")? {
        map.insert("page".to_owned(), json!(page));
    }
    if let Some(per_page) = build::u32_field(values, "per_page")? {
        map.insert("per_page".to_owned(), json!(per_page));
    }
    if let Some(expected) = build::u32_field(values, "expected_checks")? {
        map.insert("expected_checks".to_owned(), json!(expected));
    }
    if values.contains_key("required_checks") {
        map.insert(
            "required_checks".to_owned(),
            json!(build::string_list(values, "required_checks")),
        );
    }
    extra(&mut map)?;
    let request: GithubRequest = serde_json::from_value(Value::Object(map))
        .map_err(|error| ActionError::new(format!("invalid github request: {error}")))?;
    let body = serde_json::to_value(&request)
        .map_err(|error| ActionError::new(format!("serialize github request: {error}")))?;
    Ok(ActionRequest {
        method: GATEWAY_ENDPOINT.method,
        path: GATEWAY_ENDPOINT.path,
        body,
    })
}

fn gateway_op_builder(
    op: GithubOp,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    match op {
        GithubOp::RepoTree => {
            if build::string(values, "sha").is_some() && build::string(values, "ref").is_some() {
                return Err(ActionError::field(
                    "sha",
                    "repo_tree takes sha or ref, not both",
                ));
            }
            github_request(op, values, |_| Ok(()))
        }
        GithubOp::CommitsChecks => github_request(op, values, |_| Ok(())),
        GithubOp::RepoContents => github_request(op, values, |_| Ok(())),
        GithubOp::CodeSearch => github_request(op, values, |_| Ok(())),
        GithubOp::PullsMarkReady => github_request(op, values, |_| Ok(())),
        other => Err(ActionError::new(format!(
            "{} is not a git-wave gateway op",
            other.as_str()
        ))),
    }
}

macro_rules! gateway_builder {
    ($name:ident, $variant:ident) => {
        fn $name(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
            gateway_op_builder(GithubOp::$variant, values)
        }
    };
}

gateway_builder!(build_repo_tree, RepoTree);
gateway_builder!(build_repo_contents, RepoContents);
gateway_builder!(build_code_search, CodeSearch);
gateway_builder!(build_commits_checks, CommitsChecks);
gateway_builder!(build_pulls_mark_ready, PullsMarkReady);

fn gateway_entry(
    op: GithubOp,
    title: &str,
    description: &str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    let mut entry = ActionEntry::new(
        format!("github.gateway.{}", op.as_str()),
        ActionGroup::Github,
        title,
        description,
        ExecutionTarget::Github,
        ActionBinding::Gateway(op),
        GATEWAY_ENDPOINT,
        builder,
    )
    .fields(fields)
    .requires_repo();
    if op.is_write() {
        entry = entry.destructive();
    }
    entry
}

/// Catalog entries for the five parity gateway operations added by the git/GitHub wave. The
/// gateway module's `entries()` includes these alongside the original 42 operations.
#[must_use]
pub fn gateway_entries() -> Vec<ActionEntry> {
    vec![
        gateway_entry(
            GithubOp::RepoTree,
            "Repository tree",
            "Reads one allowlisted repository's recursive tree at a ref or sha, bounded in entries \
             and reporting truncation.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "Allowlisted source repository.")
                    .required()
                    .limits(build::string_limits(140)),
                sha_field(false),
                optional_ref("ref", "Ref", "Branch/tag/commit ref to read the tree at."),
            ],
            build_repo_tree,
        ),
        gateway_entry(
            GithubOp::RepoContents,
            "Repository contents",
            "Reads a file or directory listing from an allowlisted repository at an optional ref; \
             file content is base64 and bounded.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "Allowlisted source repository.")
                    .required()
                    .limits(build::string_limits(140)),
                optional_path(),
                optional_ref("ref", "Ref", "Branch/tag/commit ref for the contents read."),
                sha_field(false),
            ],
            build_repo_contents,
        ),
        gateway_entry(
            GithubOp::CodeSearch,
            "Code search",
            "Searches code inside one allowlisted repository with a bounded query and page size; \
             results from other repositories are filtered out.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "Allowlisted source repository.")
                    .required()
                    .limits(build::string_limits(140)),
                optional_query().required(),
                page_field(),
                per_page_field(),
            ],
            build_code_search,
        ),
        gateway_entry(
            GithubOp::CommitsChecks,
            "Commit checks verdict",
            "Reads a commit's check runs and combined status and returns the three-valued verdict \
             (passed/pending/failed); missing checks are never passed.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "Allowlisted source repository.")
                    .required()
                    .limits(build::string_limits(140)),
                sha_field(true),
                FieldDescriptor::integer(
                    "expected_checks",
                    "Expected checks",
                    "Minimum successful check count for a passed verdict.",
                    1,
                    1_000,
                ),
                FieldDescriptor::list(
                    "required_checks",
                    "Required checks",
                    "Check names that must each have a successful latest run.",
                ),
            ],
            build_commits_checks,
        ),
        gateway_entry(
            GithubOp::PullsMarkReady,
            "Mark pull request ready",
            "Marks a draft pull request ready for review on an allowlisted output repository; \
             protected branches are refused.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "Allowlisted output repository.")
                    .required()
                    .limits(build::string_limits(140)),
                FieldDescriptor::integer(
                    "pull_number",
                    "Pull request number",
                    "Pull request number (1-based).",
                    1,
                    4_294_967_295,
                )
                .required(),
            ],
            build_pulls_mark_ready,
        ),
    ]
}

fn build_ci_wait(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let pr = build::u64_field(values, "pr")?;
    let commit = build::string(values, "commit");
    match (pr.is_some(), commit.is_some()) {
        (true, true) => {
            return Err(ActionError::field(
                "pr",
                "pr and commit are mutually exclusive",
            ));
        }
        (false, false) => {
            return Err(ActionError::field(
                "pr",
                "exactly one of pr or commit is required",
            ));
        }
        _ => {}
    }
    build::job_request(JobKind::CiWait, values, |input| {
        input.ci_wait = Some(CiWaitSpec {
            repo: build::required_string(values, "repo")?,
            pr,
            commit,
            branch: build::string(values, "branch"),
            timeout_seconds: build::u64_field(values, "timeout_seconds")?,
        });
        Ok(())
    })
}

fn ci_wait_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::repo(
            "repo",
            "Repository",
            "owner/name on github.com on the source allowlist.",
        )
        .required()
        .limits(build::string_limits(140)),
        FieldDescriptor::integer(
            "pr",
            "Pull request",
            "Pull request number whose head checks/runs are watched; mutually exclusive with commit.",
            1,
            4_294_967_295,
        ),
        FieldDescriptor::new(
            "commit",
            "Commit",
            "Commit SHA whose checks/runs are watched; mutually exclusive with pr.",
            FieldKind::Ref,
        )
        .limits(build::string_limits(40)),
        FieldDescriptor::string(
            "branch",
            "Branch",
            "Branch name carried into the inline evidence record (PR waits use the PR head ref when omitted).",
        )
        .limits(build::string_limits(255)),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "CI wait timeout in seconds (also the job timeout), 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
    ]
}

#[allow(clippy::unnecessary_wraps)] // reason: uniform route-builder signature across all catalog builders
fn route_request(
    endpoint: Endpoint,
    values: &Map<String, Value>,
    body: Value,
) -> Result<ActionRequest, ActionError> {
    let _ = values;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn build_git_status(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    if let Some(branch) = build::string(values, "branch") {
        map.insert("branch".to_owned(), json!(branch));
    }
    route_request(GIT_STATUS_ENDPOINT, values, Value::Object(map))
}

fn build_git_diff(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    if let Some(branch) = build::string(values, "branch") {
        map.insert("branch".to_owned(), json!(branch));
    }
    if let Some(mode) = build::string(values, "mode") {
        map.insert("mode".to_owned(), json!(mode));
    }
    if let Some(from) = build::i64_field(values, "from_revision")? {
        map.insert("from_revision".to_owned(), json!(from));
    }
    if let Some(to) = build::i64_field(values, "to_revision")? {
        map.insert("to_revision".to_owned(), json!(to));
    }
    if values.contains_key("paths") {
        map.insert(
            "paths".to_owned(),
            json!(build::string_list(values, "paths")),
        );
    }
    route_request(GIT_DIFF_ENDPOINT, values, Value::Object(map))
}

fn build_git_commit(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    map.insert(
        "message".to_owned(),
        json!(build::required_string(values, "message")?),
    );
    for key in ["author", "committer", "branch"] {
        if let Some(value) = build::string(values, key) {
            map.insert(key.to_owned(), json!(value));
        }
    }
    insert_trailers(&mut map, values);
    for key in ["expected_revision", "revision"] {
        if let Some(value) = build::i64_field(values, key)? {
            map.insert(key.to_owned(), json!(value));
        }
    }
    route_request(GIT_COMMIT_ENDPOINT, values, Value::Object(map))
}

fn insert_trailers(map: &mut Map<String, Value>, values: &Map<String, Value>) {
    let trailers = build::string_list(values, "trailers");
    if !trailers.is_empty() {
        map.insert("trailers".to_owned(), json!(trailers));
    }
}

/// The body of a merge, rebase, continue or abort: the workspace, the named optional strings and
/// the expected revision.
fn history_body(
    values: &Map<String, Value>,
    optional: &[&str],
) -> Result<Map<String, Value>, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    for key in optional {
        if let Some(value) = build::string(values, key) {
            map.insert((*key).to_owned(), json!(value));
        }
    }
    if let Some(expected) = build::i64_field(values, "expected_revision")? {
        map.insert("expected_revision".to_owned(), json!(expected));
    }
    Ok(map)
}

fn build_git_merge(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = history_body(values, &["branch", "message", "author", "committer"])?;
    map.insert(
        "from".to_owned(),
        json!(build::required_string(values, "from")?),
    );
    insert_trailers(&mut map, values);
    route_request(GIT_MERGE_ENDPOINT, values, Value::Object(map))
}

fn build_git_rebase(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = history_body(values, &["branch"])?;
    map.insert(
        "onto".to_owned(),
        json!(build::required_string(values, "onto")?),
    );
    route_request(GIT_REBASE_ENDPOINT, values, Value::Object(map))
}

fn build_git_continue(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let map = history_body(values, &["branch"])?;
    route_request(GIT_CONTINUE_ENDPOINT, values, Value::Object(map))
}

fn build_git_abort(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let map = history_body(values, &["branch"])?;
    route_request(GIT_ABORT_ENDPOINT, values, Value::Object(map))
}

fn build_git_restore(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    let revision = build::i64_field(values, "revision")?
        .ok_or_else(|| ActionError::field("revision", "is required"))?;
    map.insert("revision".to_owned(), json!(revision));
    if let Some(branch) = build::string(values, "branch") {
        map.insert("branch".to_owned(), json!(branch));
    }
    if let Some(expected) = build::i64_field(values, "expected_revision")? {
        map.insert("expected_revision".to_owned(), json!(expected));
    }
    route_request(GIT_RESTORE_ENDPOINT, values, Value::Object(map))
}

fn build_git_branch(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    map.insert(
        "operation".to_owned(),
        json!(build::required_string(values, "operation")?),
    );
    for key in ["name", "from"] {
        if let Some(value) = build::string(values, key) {
            map.insert(key.to_owned(), json!(value));
        }
    }
    if let Some(expected) = build::i64_field(values, "expected_revision")? {
        map.insert("expected_revision".to_owned(), json!(expected));
    }
    route_request(GIT_BRANCH_ENDPOINT, values, Value::Object(map))
}

fn build_git_push(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    map.insert(
        "repo".to_owned(),
        json!(build::required_string(values, "repo")?),
    );
    for key in ["branch", "remote_branch", "base", "message"] {
        if let Some(value) = build::string(values, key) {
            map.insert(key.to_owned(), json!(value));
        }
    }
    if let Some(expected) = build::i64_field(values, "expected_revision")? {
        map.insert("expected_revision".to_owned(), json!(expected));
    }
    route_request(GIT_PUSH_ENDPOINT, values, Value::Object(map))
}

fn build_git_fetch(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    map.insert(
        "repo".to_owned(),
        json!(build::required_string(values, "repo")?),
    );
    map.insert(
        "ref".to_owned(),
        json!(build::required_string(values, "ref")?),
    );
    if let Some(branch) = build::string(values, "branch") {
        map.insert("branch".to_owned(), json!(branch));
    }
    if let Some(switch) = build::boolean(values, "switch") {
        map.insert("switch".to_owned(), json!(switch));
    }
    if let Some(expected) = build::i64_field(values, "expected_revision")? {
        map.insert("expected_revision".to_owned(), json!(expected));
    }
    route_request(GIT_FETCH_ENDPOINT, values, Value::Object(map))
}

fn build_pr_validation(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "workspace_id".to_owned(),
        json!(build::required_string(values, "workspace_id")?),
    );
    for key in ["base_revision", "head_revision"] {
        if let Some(value) = build::i64_field(values, key)? {
            map.insert(key.to_owned(), json!(value));
        }
    }
    route_request(PR_VALIDATION_ENDPOINT, values, Value::Object(map))
}

fn build_webhook_list(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    if let Some(limit) = build::u32_field(values, "limit")? {
        map.insert("limit".to_owned(), json!(limit));
    }
    for key in ["event", "after_delivery_id"] {
        if let Some(value) = build::string(values, key) {
            map.insert(key.to_owned(), json!(value));
        }
    }
    route_request(WEBHOOK_LIST_ENDPOINT, values, Value::Object(map))
}

fn person(name: &'static str, title: &'static str, description: &'static str) -> FieldDescriptor {
    FieldDescriptor::string(name, title, description).limits(build::string_limits(200))
}

fn trailers() -> FieldDescriptor {
    FieldDescriptor::list(
        "trailers",
        "Trailers",
        "`Key: value` lines added at the end of the message, at most 32. Sign off with \
         `Signed-off-by: Name <email>`.",
    )
}

#[allow(clippy::too_many_arguments)] // reason: declarative catalog helper pairing the metadata of one action entry
fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    endpoint: Endpoint,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
    requires_repo: bool,
    destructive: bool,
) -> ActionEntry {
    let mut entry = ActionEntry::new(
        id,
        ActionGroup::Github,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: endpoint.method,
            path: endpoint.path,
        },
        endpoint,
        builder,
    )
    .fields(fields);
    if requires_repo {
        entry = entry.requires_repo();
    }
    if destructive {
        entry = entry.destructive();
    }
    entry
}

/// Every git/CI/PR-validation/webhook entry plus the parity gateway ops.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    let entries = vec![
        ActionEntry::new(
            "job.ci_wait",
            ActionGroup::Execution,
            "Wait for CI",
            "Polls GitHub check runs and Actions runs for a pull request or commit until terminal \
             state or timeout; missing checks are never reported as success. No source tree is used.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::CiWait),
            JOB_ENDPOINT,
            build_ci_wait,
        )
        .fields(ci_wait_fields())
        .requires_repo(),
        route_entry(
            "git.status",
            "Workspace git status",
            "Reads the workspace branch, head commit, dirty working tree, remote base and push state.",
            GIT_STATUS_ENDPOINT,
            vec![workspace_id(), optional_branch()],
            build_git_status,
            true,
            false,
        ),
        route_entry(
            "git.diff",
            "Workspace git diff",
            "Compares the branch head, base snapshot, numbered revisions or working tree with a \
             bounded unified diff.",
            GIT_DIFF_ENDPOINT,
            vec![
                workspace_id(),
                optional_branch(),
                FieldDescriptor::choice(
                    "mode",
                    "Mode",
                    "Comparison mode.",
                    &["working", "base", "revisions"],
                ),
                FieldDescriptor::integer("from_revision", "From revision", "Base revision.", 0, i64::MAX),
                FieldDescriptor::integer("to_revision", "To revision", "Head revision.", 0, i64::MAX),
                FieldDescriptor::list("paths", "Paths", "Exact workspace paths to include."),
            ],
            build_git_diff,
            true,
            false,
        ),
        route_entry(
            "git.commit",
            "Commit workspace branch",
            "Creates a local commit mapped to a workspace revision and advances the branch; never \
             writes to GitHub.",
            GIT_COMMIT_ENDPOINT,
            vec![
                workspace_id(),
                FieldDescriptor::text("message", "Message", "Commit message, 1..=10000 bytes.").required(),
                person("author", "Author", "Commit author, `Name <email>`."),
                person("committer", "Committer", "Committer, `Name <email>`; default the author."),
                trailers(),
                optional_branch(),
                expected_revision(),
                FieldDescriptor::integer(
                    "revision",
                    "Revision",
                    "Workspace revision to map the commit to; default current.",
                    0,
                    i64::MAX,
                ),
            ],
            build_git_commit,
            true,
            true,
        ),
        route_entry(
            "git.restore",
            "Restore workspace revision",
            "Restores the workspace tree to a recorded revision without rewriting branch history.",
            GIT_RESTORE_ENDPOINT,
            vec![
                workspace_id(),
                FieldDescriptor::integer("revision", "Revision", "Target workspace revision.", 0, i64::MAX)
                    .required(),
                optional_branch(),
                expected_revision(),
            ],
            build_git_restore,
            true,
            true,
        ),
        route_entry(
            "git.branch",
            "Workspace branches",
            "Creates, lists or switches workspace branches. switch checks the branch out: it writes \
             the branch's files into the workspace and needs a clean working tree unless both \
             have the same files.",
            GIT_BRANCH_ENDPOINT,
            vec![
                workspace_id(),
                FieldDescriptor::choice(
                    "operation",
                    "Operation",
                    "Branch operation.",
                    &["create", "list", "switch"],
                )
                .required(),
                FieldDescriptor::new("name", "Name", "Branch name.", FieldKind::Ref)
                    .limits(build::string_limits(255)),
                FieldDescriptor::new(
                    "from",
                    "From",
                    "Source branch name or local commit id for create.",
                    FieldKind::Ref,
                )
                .limits(build::string_limits(255)),
                expected_revision(),
            ],
            build_git_branch,
            true,
            true,
        ),
        route_entry(
            "git.push",
            "Push workspace branch",
            "Explicitly pushes a committed branch to an allowlisted output repository; refuses \
             protected/default branches and stale remotes.",
            GIT_PUSH_ENDPOINT,
            vec![
                workspace_id(),
                optional_branch(),
                FieldDescriptor::repo("repo", "Repository", "Allowlisted output repository owner/name.")
                    .required()
                    .limits(build::string_limits(140)),
                optional_ref("remote_branch", "Remote branch", "Remote branch name; default local name."),
                optional_ref("base", "Base ref", "Base ref when creating a new remote branch."),
                FieldDescriptor::text("message", "Message", "Optional remote commit message.")
                    .limits(build::string_limits(10_000)),
                expected_revision(),
            ],
            build_git_push,
            true,
            true,
        ),
        route_entry(
            "git.fetch",
            "Fetch GitHub ref",
            "Fetches a ref of an allowlisted source repository with its real commit SHA and \
             parents; never writes to GitHub. A branch only moves forward: if it has commits of \
             its own the response has relation=diverged and merge_required=true, and git.merge \
             or git.rebase brings fetched_commit in. To sync with main, fetch it into a branch \
             such as origin-main, then merge from origin-main.",
            GIT_FETCH_ENDPOINT,
            vec![
                workspace_id(),
                FieldDescriptor::repo("repo", "Repository", "Allowlisted source repository owner/name.")
                    .required()
                    .limits(build::string_limits(140)),
                optional_ref("ref", "Ref", "Source branch, tag or commit.").required(),
                optional_branch(),
                FieldDescriptor::boolean("switch", "Switch", "Make the fetched branch current."),
                expected_revision(),
            ],
            build_git_fetch,
            true,
            true,
        ),
        route_entry(
            "git.merge",
            "Merge into workspace branch",
            "Merges a workspace branch or a fetched commit: a fast-forward, or a merge commit with \
             both sides as parents. Conflicts are listed and written into the files with markers; \
             edit those files, then call git.continue, or git.abort to go back.",
            GIT_MERGE_ENDPOINT,
            vec![
                workspace_id(),
                optional_ref("from", "From", "Branch name or commit id to merge in.").required(),
                optional_branch(),
                FieldDescriptor::text("message", "Message", "Merge commit message; default names the two sides.")
                    .limits(build::string_limits(10_000)),
                person("author", "Author", "Merge commit author, `Name <email>`."),
                person("committer", "Committer", "Merge committer, `Name <email>`; default the author."),
                trailers(),
                expected_revision(),
            ],
            build_git_merge,
            true,
            true,
        ),
        route_entry(
            "git.rebase",
            "Rebase workspace branch",
            "Replays the branch's own commits onto another branch or fetched commit. The commits \
             get new ids, so a branch that was already pushed should merge instead: a push never \
             forces. Conflicts are handled as in git.merge.",
            GIT_REBASE_ENDPOINT,
            vec![
                workspace_id(),
                optional_ref("onto", "Onto", "Branch name or commit id to rebase onto.").required(),
                optional_branch(),
                expected_revision(),
            ],
            build_git_rebase,
            true,
            true,
        ),
        route_entry(
            "git.continue",
            "Continue merge or rebase",
            "Completes a merge or rebase after its conflicts were resolved in the workspace files; \
             refused while a listed file still has conflict markers.",
            GIT_CONTINUE_ENDPOINT,
            vec![workspace_id(), optional_branch(), expected_revision()],
            build_git_continue,
            true,
            true,
        ),
        route_entry(
            "git.abort",
            "Abort merge or rebase",
            "Drops a merge or rebase in progress and restores the branch and files from before it.",
            GIT_ABORT_ENDPOINT,
            vec![workspace_id(), optional_branch(), expected_revision()],
            build_git_abort,
            true,
            true,
        ),
        route_entry(
            "validation.pr",
            "Validate pull request",
            "Produces a deterministic PR validation evidence bundle: diff, changed symbols, \
             symbol-outline AST diff and public API breaking changes, graph impact, deterministic \
             security/logic/performance/maintainability findings, test-coverage correlation, \
             documentation sync checks, rule findings, test recommendations and score. Semantic \
             review needs an external model.",
            PR_VALIDATION_ENDPOINT,
            vec![
                workspace_id(),
                FieldDescriptor::integer(
                    "base_revision",
                    "Base revision",
                    "Base revision side; default 0 (creation/base snapshot).",
                    0,
                    i64::MAX,
                ),
                FieldDescriptor::integer(
                    "head_revision",
                    "Head revision",
                    "Head revision side; default the current working tree.",
                    0,
                    i64::MAX,
                ),
            ],
            build_pr_validation,
            true,
            false,
        ),
        route_entry(
            "webhooks.list",
            "List webhook events",
            "Lists stored GitHub webhook deliveries tenant-scoped, newest delivery id first.",
            WEBHOOK_LIST_ENDPOINT,
            vec![
                FieldDescriptor::integer("limit", "Limit", "Maximum events (1..=100).", 1, 100),
                FieldDescriptor::string("event", "Event", "Filter by GitHub event name.")
                    .limits(build::string_limits(128)),
                FieldDescriptor::string("after_delivery_id", "After delivery", "Delivery id cursor.")
                    .limits(build::string_limits(128)),
            ],
            build_webhook_list,
            false,
            false,
        ),
    ];
    entries
}
