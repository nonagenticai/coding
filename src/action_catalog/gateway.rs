//! Catalog entries for every typed operation of the server-side GitHub gateway
//! (`POST /api/github`).
//!
//! Each entry binds one [`GithubOp`], exposes the relevant [`GithubRequest`] fields with their
//! real bounds, and builds the typed [`GithubRequest`] body directly from the field map.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, FieldLimits,
};
use crate::github_gateway::{
    ALL_OPS, FileChange, GithubAccess, GithubOp, GithubRequest, GithubState, MergeMethod,
    ReviewEvent,
};

const GATEWAY_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/github",
};

const STATES: &[&str] = &["open", "closed", "all"];
/// `issues_update`, `issues_milestones_create` and `pulls_update` reject `state: "all"`.
const WRITE_STATES: &[&str] = &["open", "closed"];
const REVIEW_EVENTS: &[&str] = &["approve", "request_changes", "comment"];
const MERGE_METHODS: &[&str] = &["merge", "squash", "rebase"];

fn repo() -> FieldDescriptor {
    FieldDescriptor::repo(
        "repo",
        "Repository",
        "Target repository owner/name on github.com; the operation's allowlist must include it.",
    )
    .limits(build::string_limits(140))
}

fn owner() -> FieldDescriptor {
    FieldDescriptor::string(
        "owner",
        "Organisation",
        "GitHub organisation whose repositories are listed; results are filtered to the source \
         allowlist.",
    )
    .limits(build::string_limits(39))
}

fn issue_number() -> FieldDescriptor {
    FieldDescriptor::integer(
        "issue_number",
        "Issue number",
        "Issue number (1-based).",
        1,
        4_294_967_295,
    )
}

fn pull_number() -> FieldDescriptor {
    FieldDescriptor::integer(
        "pull_number",
        "Pull request number",
        "Pull request number (1-based).",
        1,
        4_294_967_295,
    )
}

fn milestone_number() -> FieldDescriptor {
    FieldDescriptor::integer(
        "milestone_number",
        "Milestone number",
        "Milestone number (1-based).",
        1,
        4_294_967_295,
    )
}

fn run_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "run_id",
        "Run id",
        "Actions workflow run id (1-based).",
        1,
        i64::MAX,
    )
}

fn workflow_id() -> FieldDescriptor {
    FieldDescriptor::string(
        "workflow_id",
        "Workflow id",
        "Workflow id or filename (for example ci.yml).",
    )
    .limits(build::string_limits(200))
}

fn title() -> FieldDescriptor {
    FieldDescriptor::string("title", "Title", "Issue, pull request or milestone title.")
        .limits(build::string_limits(256))
}

fn body() -> FieldDescriptor {
    FieldDescriptor::text(
        "body",
        "Body",
        "Issue, pull request, comment, review or closing comment body.",
    )
    .limits(build::string_limits(65_536))
}

fn description() -> FieldDescriptor {
    FieldDescriptor::string(
        "description",
        "Milestone description",
        "Milestone description.",
    )
    .limits(build::string_limits(1_000))
}

fn due_on() -> FieldDescriptor {
    FieldDescriptor::string(
        "due_on",
        "Due date",
        "Milestone due date in ISO-8601 (for example 2026-12-31T00:00:00Z).",
    )
    .limits(build::string_limits(40))
}

fn message() -> FieldDescriptor {
    FieldDescriptor::text(
        "message",
        "Commit message",
        "Commit message for the file-change commit.",
    )
    .limits(build::string_limits(10_000))
}

fn marker_message() -> FieldDescriptor {
    FieldDescriptor::text(
        "message",
        "Marker commit message",
        "Marker commit message (default \"lane: start\"); the Signed-off-by trailer is appended.",
    )
    .limits(build::string_limits(10_000))
}

fn commit_title() -> FieldDescriptor {
    FieldDescriptor::string(
        "commit_title",
        "Merge commit title",
        "Title of the merge commit.",
    )
    .limits(build::string_limits(256))
}

fn commit_message() -> FieldDescriptor {
    FieldDescriptor::text(
        "commit_message",
        "Merge commit message",
        "Message of the merge commit.",
    )
    .limits(build::string_limits(10_000))
}

fn state() -> FieldDescriptor {
    FieldDescriptor::choice("state", "State", "State filter or new state.", STATES)
}

fn write_state() -> FieldDescriptor {
    FieldDescriptor::choice("state", "State", "State filter or new state.", WRITE_STATES)
}

fn labels() -> FieldDescriptor {
    FieldDescriptor::list(
        "labels",
        "Labels",
        "Label names to attach, set or remove (at most 50).",
    )
    .limits(FieldLimits {
        max_items: Some(50),
        ..FieldLimits::default()
    })
}

fn assignees() -> FieldDescriptor {
    FieldDescriptor::list(
        "assignees",
        "Assignees",
        "Assignee logins to attach, set or remove (at most 10).",
    )
    .limits(FieldLimits {
        max_items: Some(10),
        ..FieldLimits::default()
    })
}

fn assignee() -> FieldDescriptor {
    FieldDescriptor::string("assignee", "Assignee", "Single assignee login filter.")
        .limits(build::string_limits(39))
}

fn clear_milestone() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "clear_milestone",
        "Clear milestone",
        "Clear the issue milestone (mutually exclusive with milestone_number).",
    )
}

fn ref_field(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor::new(name, title, description, FieldKind::Ref).limits(build::string_limits(255))
}

fn branch() -> FieldDescriptor {
    ref_field(
        "branch",
        "Branch",
        "Branch name; must not be the repository's protected default branch.",
    )
}

fn base() -> FieldDescriptor {
    ref_field("base", "Base ref", "Base branch or ref.")
}

fn head() -> FieldDescriptor {
    ref_field(
        "head",
        "Head ref",
        "Head branch or ref (owner:branch is accepted).",
    )
}

fn sha() -> FieldDescriptor {
    ref_field("sha", "Commit SHA", "Commit SHA or ref.")
}

fn head_sha() -> FieldDescriptor {
    FieldDescriptor::string(
        "head_sha",
        "Head SHA",
        "40-character hex commit SHA filter for workflow runs.",
    )
    .limits(build::string_limits(40))
}

fn page() -> FieldDescriptor {
    FieldDescriptor::integer(
        "page",
        "Page",
        "1-based page number (at most 10000).",
        1,
        10_000,
    )
}

fn per_page() -> FieldDescriptor {
    FieldDescriptor::integer("per_page", "Per page", "Items per page (1..=100).", 1, 100)
}

fn status() -> FieldDescriptor {
    FieldDescriptor::string(
        "status",
        "Run status",
        "Actions run status filter (for example completed, in_progress or queued).",
    )
    .limits(build::string_limits(64))
}

fn event() -> FieldDescriptor {
    FieldDescriptor::string(
        "event",
        "Run event",
        "Actions run event filter (for example push or pull_request).",
    )
    .limits(build::string_limits(64))
}

fn draft() -> FieldDescriptor {
    FieldDescriptor::boolean("draft", "Draft", "Open the pull request as a draft.")
}

fn review_event() -> FieldDescriptor {
    FieldDescriptor::choice(
        "review_event",
        "Review event",
        "Review action; mapped to GitHub's APPROVE, REQUEST_CHANGES or COMMENT.",
        REVIEW_EVENTS,
    )
}

fn merge_method() -> FieldDescriptor {
    FieldDescriptor::choice(
        "merge_method",
        "Merge method",
        "How the merge lands on the base branch.",
        MERGE_METHODS,
    )
}

fn expected_checks() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_checks",
        "Expected checks",
        "Minimum number of successful checks for a passing pulls_checks verdict (1..=1000).",
        1,
        1_000,
    )
}

fn required_checks() -> FieldDescriptor {
    FieldDescriptor::list(
        "required_checks",
        "Required checks",
        "Check names whose latest run must conclude success (at most 50).",
    )
    .limits(FieldLimits {
        max_items: Some(50),
        ..FieldLimits::default()
    })
}

fn changes() -> FieldDescriptor {
    FieldDescriptor::text(
        "changes",
        "File changes",
        "Required for commits_create_file_changes: JSON array of FileChange objects \
         {\"path\", \"content\"?, \"encoding\"? (utf8 or base64), \"delete\"?}; at most 100 \
         changes, 512 KiB per file and 1 MiB total.",
    )
}

fn inputs() -> FieldDescriptor {
    FieldDescriptor::text(
        "inputs",
        "Workflow inputs",
        "JSON object of string values passed as workflow dispatch inputs (at most 20 entries).",
    )
}

fn enable_debug_logging() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "enable_debug_logging",
        "Debug logging",
        "Enable debug logging on the workflow re-run.",
    )
}

fn op_ref() -> FieldDescriptor {
    ref_field("ref", "Ref", "Branch or tag the workflow dispatch runs on.")
}

fn reviewers() -> FieldDescriptor {
    FieldDescriptor::list(
        "reviewers",
        "Reviewers",
        "Reviewer logins to request or re-request (at most 15).",
    )
    .limits(FieldLimits {
        max_items: Some(15),
        ..FieldLimits::default()
    })
}

fn comment_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "comment_id",
        "Review comment id",
        "Review comment id (1-based).",
        1,
        i64::MAX,
    )
}

fn thread_id() -> FieldDescriptor {
    FieldDescriptor::string(
        "thread_id",
        "Review thread id",
        "GitHub review thread node id.",
    )
    .limits(build::string_limits(128))
}

fn check_run_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "check_run_id",
        "Check run id",
        "Check run id (1-based).",
        1,
        i64::MAX,
    )
}

fn artifact_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "artifact_id",
        "Artifact id",
        "Workflow artifact id (1-based).",
        1,
        i64::MAX,
    )
}

fn ruleset_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "ruleset_id",
        "Ruleset id",
        "Repository ruleset id (1-based).",
        1,
        i64::MAX,
    )
}

fn tag() -> FieldDescriptor {
    ref_field("tag", "Tag", "Tag name (for example v1.2.0).")
}

fn prerelease() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "prerelease",
        "Prerelease",
        "Mark the release as a prerelease.",
    )
}

fn target_commitish() -> FieldDescriptor {
    ref_field(
        "target_commitish",
        "Target commitish",
        "Branch or commit SHA the release tag targets.",
    )
}

fn expected_head_sha() -> FieldDescriptor {
    FieldDescriptor::string(
        crate::github_gateway::FIELD_EXPECTED_HEAD_SHA,
        "Expected head SHA",
        "40-character hex commit SHA the pull request head (pulls_update_branch) or the branch \
         head (commits_create_file_changes) must still name.",
    )
    .limits(build::string_limits(40))
}

fn max_bytes() -> FieldDescriptor {
    FieldDescriptor::integer(
        "max_bytes",
        "Max bytes",
        "Byte cap for the returned part (1..=1048576).",
        1,
        1_048_576,
    )
}

fn log_max_bytes() -> FieldDescriptor {
    FieldDescriptor::integer(
        "max_bytes",
        "Max bytes",
        "Byte cap for the returned log text (1..=524288, default 65536); the oldest lines drop first.",
        1,
        524_288,
    )
}

fn artifact_path() -> FieldDescriptor {
    FieldDescriptor::path(
        "path",
        "File path",
        "Path of the file inside the artifact, as listed.",
    )
    .limits(build::string_limits(512))
}

fn search_query() -> FieldDescriptor {
    FieldDescriptor::string(
        "query",
        "Query",
        "Words, quoted phrases and narrowing qualifiers such as is:open, label:, author: or in:title. repo:, org:, user:, OR and parentheses are refused.",
    )
    .limits(build::string_limits(256))
}

fn own_comment_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "comment_id",
        "Comment id",
        "Id of an issue or pull request conversation comment.",
        1,
        i64::MAX,
    )
}

fn path_field() -> FieldDescriptor {
    FieldDescriptor::path(
        "path",
        "Path",
        "Repository-relative file or directory path; empty is the repository root.",
    )
    .limits(build::string_limits(512))
}

fn query_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "query",
        "Query",
        "Words, quoted phrases and the qualifiers extension, filename, in, language, path and size. Quote text that contains a colon or parentheses.",
    )
    .limits(build::string_limits(256))
}

fn job_id() -> FieldDescriptor {
    FieldDescriptor::integer(
        "job_id",
        "Job id",
        "Actions job id from actions_runs_jobs_get (1-based).",
        1,
        i64::MAX,
    )
}

fn tail_lines() -> FieldDescriptor {
    FieldDescriptor::integer(
        "tail_lines",
        "Tail lines",
        "Newest selected log lines to return (1..=2000, default 200).",
        1,
        2_000,
    )
}

fn pattern() -> FieldDescriptor {
    FieldDescriptor::string(
        "pattern",
        "Pattern",
        "Keep only log lines containing this text, plus context_lines around each match.",
    )
    .limits(build::string_limits(256))
}

fn regex() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "regex",
        "Regular expression",
        "Treat pattern as a regular expression instead of literal text.",
    )
}

fn ignore_case() -> FieldDescriptor {
    FieldDescriptor::boolean(
        "ignore_case",
        "Ignore case",
        "Match pattern without regard to case.",
    )
}

fn context_lines() -> FieldDescriptor {
    FieldDescriptor::integer(
        "context_lines",
        "Context lines",
        "Lines kept before and after each match (0..=20).",
        0,
        20,
    )
}

fn offset() -> FieldDescriptor {
    FieldDescriptor::integer(
        "offset",
        "Offset",
        "First byte to return (default 0); continue with next_offset.",
        0,
        i64::MAX,
    )
}

fn workspace_id() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace id",
        "Workspace that receives the file.",
    )
    .limits(build::string_limits(64))
}

fn workspace_path() -> FieldDescriptor {
    FieldDescriptor::path(
        "workspace_path",
        "Workspace path",
        "Workspace-relative path to write; defaults to path.",
    )
    .limits(build::string_limits(512))
}

fn expected_revision() -> FieldDescriptor {
    FieldDescriptor::integer(
        "expected_revision",
        "Expected revision",
        "Refuse the write unless the workspace is still at this revision.",
        0,
        i64::MAX,
    )
}

fn sub_issue_number() -> FieldDescriptor {
    FieldDescriptor::integer(
        "sub_issue_number",
        "Sub-issue number",
        "Number of the child issue in the same repository.",
        1,
        i64::from(u32::MAX),
    )
}

fn project_number() -> FieldDescriptor {
    FieldDescriptor::integer(
        "project_number",
        "Project number",
        "Number of a Projects v2 project owned by the owner of repo.",
        1,
        2_147_483_647,
    )
}

fn project_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "project_field",
        "Project field",
        "Name of the project field, for example Status.",
    )
    .limits(build::string_limits(256))
}

fn project_value() -> FieldDescriptor {
    FieldDescriptor::string(
        "project_value",
        "Project value",
        "Value of project_field, for example Ready.",
    )
    .limits(build::string_limits(256))
}

fn cursor() -> FieldDescriptor {
    FieldDescriptor::string("cursor", "Cursor", "next_cursor of the previous page.")
        .limits(build::string_limits(512))
}

#[allow(clippy::too_many_lines)] // reason: one flat required/optional field table per operation.
fn fields(op: GithubOp) -> Vec<FieldDescriptor> {
    match op {
        GithubOp::IssuesCreate => vec![
            repo().required(),
            title().required(),
            body(),
            labels(),
            assignees(),
            milestone_number(),
        ],
        GithubOp::IssuesGet | GithubOp::IssuesReopen => {
            vec![repo().required(), issue_number().required()]
        }
        GithubOp::IssuesList => vec![
            repo().required(),
            state(),
            labels(),
            assignee(),
            milestone_number(),
            page(),
            per_page(),
        ],
        GithubOp::IssuesUpdate => vec![
            repo().required(),
            issue_number().required(),
            title(),
            body(),
            write_state(),
            labels(),
            assignees(),
            milestone_number(),
            clear_milestone(),
        ],
        GithubOp::IssuesComment => vec![
            repo().required(),
            issue_number().required(),
            body().required(),
        ],
        GithubOp::IssuesClose => vec![repo().required(), issue_number().required(), body()],
        GithubOp::IssuesLabelsAdd | GithubOp::IssuesLabelsRemove => vec![
            repo().required(),
            issue_number().required(),
            labels().required(),
        ],
        GithubOp::IssuesAssigneesAdd | GithubOp::IssuesAssigneesRemove => vec![
            repo().required(),
            issue_number().required(),
            assignees().required(),
        ],
        GithubOp::IssuesMilestonesList => vec![repo().required(), state(), page(), per_page()],
        GithubOp::IssuesMilestonesCreate => vec![
            repo().required(),
            title().required(),
            write_state(),
            description(),
            due_on(),
        ],
        GithubOp::BranchesList
        | GithubOp::WorkflowsList
        | GithubOp::TagsList
        | GithubOp::ReleasesList => {
            vec![repo().required(), page(), per_page()]
        }
        GithubOp::BranchesGet | GithubOp::BranchesDelete => {
            vec![repo().required(), branch().required()]
        }
        GithubOp::BranchesCreate => vec![repo().required(), branch().required(), sha(), base()],
        GithubOp::BranchesClaim => vec![
            repo().required(),
            branch().required(),
            base(),
            marker_message(),
        ],
        GithubOp::CommitsGet | GithubOp::CommitsFiles => {
            vec![repo().required(), sha().required()]
        }
        GithubOp::CommitsCompare => vec![repo().required(), base().required(), head().required()],
        GithubOp::CommitsCreateFileChanges => vec![
            repo().required(),
            branch().required(),
            message().required(),
            changes().required(),
            expected_head_sha(),
        ],
        GithubOp::PullsCreate => vec![
            repo().required(),
            title().required(),
            head().required(),
            base(),
            body(),
            draft(),
        ],
        GithubOp::PullsGet | GithubOp::PullsFiles | GithubOp::PullsReviewThreadsList => {
            vec![repo().required(), pull_number().required()]
        }
        GithubOp::PullsList => vec![
            repo().required(),
            state(),
            head(),
            base(),
            page(),
            per_page(),
        ],
        GithubOp::PullsListFiles
        | GithubOp::PullsCommitsList
        | GithubOp::PullsReviewsList
        | GithubOp::PullsReviewCommentsList => vec![
            repo().required(),
            pull_number().required(),
            page(),
            per_page(),
        ],
        GithubOp::PullsUpdate => vec![
            repo().required(),
            pull_number().required(),
            title(),
            body(),
            write_state(),
            base(),
        ],
        GithubOp::PullsReview => vec![
            repo().required(),
            pull_number().required(),
            review_event().required(),
            body(),
            sha(),
        ],
        GithubOp::PullsComment => vec![
            repo().required(),
            pull_number().required(),
            body().required(),
        ],
        GithubOp::PullsChecks => vec![
            repo().required(),
            pull_number().required(),
            expected_checks(),
            required_checks(),
        ],
        GithubOp::PullsMerge => vec![
            repo().required(),
            pull_number().required(),
            merge_method(),
            commit_title(),
            commit_message(),
            sha(),
        ],
        GithubOp::ActionsRunsList => vec![
            repo().required(),
            branch(),
            status(),
            event(),
            head_sha(),
            page(),
            per_page(),
        ],
        GithubOp::ActionsRunsGet | GithubOp::ActionsRunsLogs | GithubOp::ActionsRunsCancel => {
            vec![repo().required(), run_id().required()]
        }
        GithubOp::ActionsRunsRerun | GithubOp::ActionsRunsRerunFailed => vec![
            repo().required(),
            run_id().required(),
            enable_debug_logging(),
        ],
        GithubOp::WorkflowsDispatch => vec![
            repo().required(),
            workflow_id().required(),
            op_ref().required(),
            inputs(),
        ],
        GithubOp::WorkflowsEnable | GithubOp::WorkflowsDisable => {
            vec![repo().required(), workflow_id().required()]
        }
        GithubOp::ReposGet => vec![repo().required()],
        GithubOp::RulesetsList => vec![repo().required(), page(), per_page()],
        GithubOp::ReposList => vec![owner().required(), page(), per_page()],
        GithubOp::RepoTree => vec![repo().required(), sha(), op_ref()],
        GithubOp::RepoContents => vec![repo().required(), path_field(), op_ref(), sha()],
        GithubOp::CodeSearch => vec![
            repo().required(),
            query_field().required(),
            page(),
            per_page(),
        ],
        GithubOp::CommitsChecks => vec![
            repo().required(),
            sha().required(),
            expected_checks(),
            required_checks(),
        ],
        GithubOp::PullsReviewThreadReply => vec![
            repo().required(),
            pull_number().required(),
            body().required(),
            thread_id(),
            comment_id(),
        ],
        GithubOp::PullsReviewThreadResolve | GithubOp::PullsReviewThreadUnresolve => {
            vec![
                repo().required(),
                pull_number().required(),
                thread_id().required(),
            ]
        }
        GithubOp::PullsReviewersRequest => {
            vec![
                repo().required(),
                pull_number().required(),
                reviewers().required(),
            ]
        }
        GithubOp::PullsAssigneesAdd | GithubOp::PullsAssigneesRemove => vec![
            repo().required(),
            pull_number().required(),
            assignees().required(),
        ],
        GithubOp::PullsLabelsAdd | GithubOp::PullsLabelsRemove => vec![
            repo().required(),
            pull_number().required(),
            labels().required(),
        ],
        GithubOp::PullsMarkReady
        | GithubOp::PullsConvertDraft
        | GithubOp::PullsAutoMergeDisable
        | GithubOp::PullsMergeQueueEnqueue
        | GithubOp::PullsMergeQueueDequeue
        | GithubOp::PullsMergeState
        | GithubOp::PullsClose
        | GithubOp::PullsReopen => vec![repo().required(), pull_number().required()],
        GithubOp::PullsAutoMergeEnable => {
            vec![repo().required(), pull_number().required(), merge_method()]
        }
        GithubOp::PullsUpdateBranch => vec![
            repo().required(),
            pull_number().required(),
            expected_head_sha(),
        ],
        GithubOp::ChecksAnnotationsList => vec![repo().required(), check_run_id(), sha()],
        GithubOp::ActionsRunsJobsGet => vec![repo().required(), run_id().required()],
        GithubOp::ActionsArtifactsList => vec![repo().required(), run_id(), page(), per_page()],
        GithubOp::ActionsArtifactDownload => vec![
            repo().required(),
            artifact_id().required(),
            offset(),
            max_bytes(),
        ],
        GithubOp::TagsCreate => vec![repo().required(), tag().required(), sha().required()],
        GithubOp::ReleasesCreate => vec![
            repo().required(),
            tag().required(),
            title(),
            body(),
            draft(),
            prerelease(),
            target_commitish(),
        ],
        GithubOp::RulesetsGet => vec![repo().required(), ruleset_id().required()],
        GithubOp::BranchProtectionGet => vec![repo().required(), branch().required()],
        GithubOp::ActionsJobLogs => vec![
            repo().required(),
            job_id().required(),
            tail_lines(),
            pattern(),
            regex(),
            ignore_case(),
            context_lines(),
            log_max_bytes(),
        ],
        GithubOp::ActionsArtifactFileGet => vec![
            repo().required(),
            artifact_id().required(),
            artifact_path(),
            offset(),
            max_bytes(),
        ],
        GithubOp::ActionsArtifactExtract => vec![
            repo().required(),
            artifact_id().required(),
            artifact_path().required(),
            workspace_id().required(),
            workspace_path(),
            expected_revision(),
        ],
        GithubOp::IssuesSubIssuesList | GithubOp::IssuesCommentsList => vec![
            repo().required(),
            issue_number().required(),
            page(),
            per_page(),
        ],
        GithubOp::IssuesSubIssuesAdd | GithubOp::IssuesSubIssuesRemove => vec![
            repo().required(),
            issue_number().required(),
            sub_issue_number().required(),
        ],
        GithubOp::IssuesSearch | GithubOp::PullsSearch => vec![
            repo().required(),
            search_query().required(),
            page(),
            per_page(),
        ],
        GithubOp::ProjectsItemsList => vec![
            repo().required(),
            project_number().required(),
            project_field(),
            project_value(),
            per_page(),
            cursor(),
        ],
        GithubOp::ProjectsItemFieldSet => vec![
            repo().required(),
            project_number().required(),
            issue_number(),
            pull_number(),
            project_field().required(),
            project_value().required(),
        ],
        GithubOp::IssuesCommentEdit => vec![
            repo().required(),
            own_comment_id().required(),
            body().required(),
        ],
        GithubOp::IssuesCommentDelete => vec![repo().required(), own_comment_id().required()],
    }
}

fn op_title(op: GithubOp) -> &'static str {
    match op {
        GithubOp::IssuesCreate => "Create issue",
        GithubOp::IssuesGet => "Get issue",
        GithubOp::IssuesList => "List issues",
        GithubOp::IssuesUpdate => "Update issue",
        GithubOp::IssuesComment => "Comment on issue",
        GithubOp::IssuesClose => "Close issue",
        GithubOp::IssuesLabelsAdd => "Add issue labels",
        GithubOp::IssuesLabelsRemove => "Remove issue labels",
        GithubOp::IssuesAssigneesAdd => "Add issue assignees",
        GithubOp::IssuesAssigneesRemove => "Remove issue assignees",
        GithubOp::IssuesMilestonesList => "List milestones",
        GithubOp::IssuesMilestonesCreate => "Create milestone",
        GithubOp::BranchesList => "List branches",
        GithubOp::BranchesGet => "Get branch",
        GithubOp::BranchesCreate => "Create branch",
        GithubOp::BranchesClaim => "Claim a lane branch",
        GithubOp::BranchesDelete => "Delete branch",
        GithubOp::CommitsGet => "Get commit",
        GithubOp::CommitsFiles => "Commit changed files",
        GithubOp::CommitsCompare => "Compare refs",
        GithubOp::CommitsCreateFileChanges => "Commit file changes",
        GithubOp::PullsCreate => "Create pull request",
        GithubOp::PullsGet => "Get pull request",
        GithubOp::PullsFiles => "Pull request changed files",
        GithubOp::PullsList => "List pull requests",
        GithubOp::PullsListFiles => "List pull request files",
        GithubOp::PullsCommitsList => "List pull request commits",
        GithubOp::PullsUpdate => "Update pull request",
        GithubOp::PullsReview => "Review pull request",
        GithubOp::PullsComment => "Comment on pull request",
        GithubOp::PullsChecks => "Pull request checks verdict",
        GithubOp::PullsMerge => "Merge pull request",
        GithubOp::ActionsRunsList => "List workflow runs",
        GithubOp::ActionsRunsGet => "Get workflow run",
        GithubOp::ActionsRunsLogs => "Download workflow run logs",
        GithubOp::ActionsRunsRerun => "Re-run workflow run",
        GithubOp::ActionsRunsCancel => "Cancel workflow run",
        GithubOp::WorkflowsList => "List workflows",
        GithubOp::WorkflowsDispatch => "Dispatch workflow",
        GithubOp::WorkflowsEnable => "Enable workflow",
        GithubOp::WorkflowsDisable => "Disable workflow",
        GithubOp::ReposGet => "Get repository",
        GithubOp::ReposList => "List organisation repositories",
        GithubOp::RepoTree => "Repository tree",
        GithubOp::RepoContents => "Repository contents",
        GithubOp::CodeSearch => "Code search",
        GithubOp::CommitsChecks => "Commit checks verdict",
        GithubOp::PullsMarkReady => "Mark pull request ready",
        GithubOp::PullsReviewsList => "List pull request reviews",
        GithubOp::PullsReviewCommentsList => "List pull request review comments",
        GithubOp::PullsReviewThreadsList => "List pull request review threads",
        GithubOp::PullsReviewThreadReply => "Reply to review thread",
        GithubOp::PullsReviewThreadResolve => "Resolve review thread",
        GithubOp::PullsReviewThreadUnresolve => "Unresolve review thread",
        GithubOp::PullsReviewersRequest => "Request pull request reviewers",
        GithubOp::PullsAssigneesAdd => "Add pull request assignees",
        GithubOp::PullsAssigneesRemove => "Remove pull request assignees",
        GithubOp::PullsLabelsAdd => "Add pull request labels",
        GithubOp::PullsLabelsRemove => "Remove pull request labels",
        GithubOp::PullsConvertDraft => "Convert pull request to draft",
        GithubOp::PullsAutoMergeEnable => "Enable pull request auto-merge",
        GithubOp::PullsAutoMergeDisable => "Disable pull request auto-merge",
        GithubOp::PullsMergeQueueEnqueue => "Enqueue pull request",
        GithubOp::PullsMergeQueueDequeue => "Dequeue pull request",
        GithubOp::PullsMergeState => "Read pull request merge state",
        GithubOp::PullsUpdateBranch => "Update pull request branch",
        GithubOp::PullsClose => "Close pull request",
        GithubOp::PullsReopen => "Reopen pull request",
        GithubOp::IssuesReopen => "Reopen issue",
        GithubOp::ChecksAnnotationsList => "List check-run annotations",
        GithubOp::ActionsRunsJobsGet => "Read workflow run jobs",
        GithubOp::ActionsArtifactsList => "List workflow artifacts",
        GithubOp::ActionsArtifactDownload => "Download workflow artifact",
        GithubOp::TagsList => "List tags",
        GithubOp::TagsCreate => "Create tag",
        GithubOp::ReleasesList => "List releases",
        GithubOp::ReleasesCreate => "Create release",
        GithubOp::RulesetsList => "List rulesets",
        GithubOp::RulesetsGet => "Get ruleset",
        GithubOp::BranchProtectionGet => "Get branch protection",
        GithubOp::ActionsJobLogs => "Read workflow job log",
        GithubOp::ActionsArtifactFileGet => "Read workflow artifact file",
        GithubOp::ActionsArtifactExtract => "Extract workflow artifact file",
        GithubOp::IssuesSubIssuesList => "List sub-issues",
        GithubOp::IssuesSubIssuesAdd => "Add sub-issue",
        GithubOp::IssuesSubIssuesRemove => "Remove sub-issue",
        GithubOp::ActionsRunsRerunFailed => "Re-run failed jobs",
        GithubOp::IssuesSearch => "Search issues",
        GithubOp::PullsSearch => "Search pull requests",
        GithubOp::ProjectsItemsList => "List project items",
        GithubOp::ProjectsItemFieldSet => "Set project item field",
        GithubOp::IssuesCommentEdit => "Edit own comment",
        GithubOp::IssuesCommentDelete => "Delete own comment",
        GithubOp::IssuesCommentsList => "List issue comments",
    }
}

#[allow(clippy::too_many_lines)] // reason: one honest intent sentence per closed gateway op.
fn op_intent(op: GithubOp) -> &'static str {
    match op {
        GithubOp::IssuesCreate => {
            "Creates an issue with a title and optional body, labels, assignees and milestone."
        }
        GithubOp::IssuesGet => "Reads one issue by number; a pull request number is refused.",
        GithubOp::IssuesList => {
            "Lists issues excluding pull requests, with optional state, label, assignee, milestone \
             and paging filters."
        }
        GithubOp::IssuesUpdate => {
            "Updates an issue's title, body, state, labels, assignees or milestone; clear_milestone \
             clears the milestone."
        }
        GithubOp::IssuesComment => "Posts a comment on an issue or pull request.",
        GithubOp::IssuesClose => "Closes an issue, optionally posting a closing comment first.",
        GithubOp::IssuesLabelsAdd => "Adds labels to an issue and returns the updated issue.",
        GithubOp::IssuesLabelsRemove => {
            "Removes labels from an issue and returns the updated issue."
        }
        GithubOp::IssuesAssigneesAdd => "Adds assignees to an issue and returns the updated issue.",
        GithubOp::IssuesAssigneesRemove => {
            "Removes assignees from an issue and returns the updated issue."
        }
        GithubOp::IssuesMilestonesList => {
            "Lists repository milestones with optional state and paging filters."
        }
        GithubOp::IssuesMilestonesCreate => {
            "Creates a milestone with a title and optional state, description and due date."
        }
        GithubOp::BranchesList => "Lists repository branches with paging.",
        GithubOp::BranchesGet => "Reads one branch by name.",
        GithubOp::BranchesCreate => {
            "Creates a branch at a commit SHA or from a base branch (sha and base are mutually \
             exclusive)."
        }
        GithubOp::BranchesClaim => {
            "Claims a lane branch by creating an empty marker commit (message \"lane: start\" unless \
             message is given, signed off as the commit's own author, identical tree, one parent \
             at base) and pointing the new branch at it; refuses an existing branch with 409 \
             branch_exists naming the existing head sha."
        }
        GithubOp::BranchesDelete => "Deletes a non-default branch.",
        GithubOp::CommitsGet => "Reads one commit by sha or ref.",
        GithubOp::CommitsFiles => "Lists the files changed by a commit with bounded patches.",
        GithubOp::CommitsCompare => {
            "Compares base...head and returns a bounded commit list and file patches."
        }
        GithubOp::CommitsCreateFileChanges => {
            "Creates one commit on a non-default branch from a batch of file writes and deletions, \
             then moves the branch. An optional expected_head_sha (full 40-hex commit sha) is \
             enforced: a moved head answers 409 head_moved with the current head and writes \
             nothing."
        }
        GithubOp::PullsCreate => {
            "Opens a pull request with a title, head branch and optional base, body and draft flag."
        }
        GithubOp::PullsGet => "Reads one pull request by number.",
        GithubOp::PullsFiles => {
            "Lists a pull request's changed files as one bounded response with patches."
        }
        GithubOp::PullsList => {
            "Lists pull requests with optional state, head, base and paging filters."
        }
        GithubOp::PullsListFiles => "Pages through the raw GitHub file list for a pull request.",
        GithubOp::PullsCommitsList => "Lists the commits in a pull request, paged and bounded.",
        GithubOp::PullsUpdate => "Updates a pull request's title, body, state or base.",
        GithubOp::PullsReview => {
            "Submits a pull request review (approve, request changes or comment); a body is \
             required unless approving."
        }
        GithubOp::PullsComment => "Posts a comment on a pull request.",
        GithubOp::PullsChecks => {
            "Reads a pull request's check runs and combined status and returns a three-valued \
             verdict."
        }
        GithubOp::PullsMerge => {
            "Merges a pull request with an optional merge method, commit title/message and \
             expected sha."
        }
        GithubOp::ActionsRunsList => {
            "Lists Actions workflow runs with optional branch, status, event, head_sha and paging \
             filters."
        }
        GithubOp::ActionsRunsGet => "Reads an Actions workflow run together with its jobs.",
        GithubOp::ActionsRunsLogs => {
            "Downloads an Actions workflow run's log archive as base64 (at most 8 MiB). The archive is not redacted; use actions_job_logs to read a log."
        }
        GithubOp::ActionsRunsRerun => {
            "Re-runs an Actions workflow run, optionally enabling debug logging."
        }
        GithubOp::ActionsRunsCancel => "Cancels an Actions workflow run.",
        GithubOp::WorkflowsList => "Lists Actions workflows with paging.",
        GithubOp::WorkflowsDispatch => {
            "Dispatches a workflow on a ref with optional string inputs."
        }
        GithubOp::WorkflowsEnable => "Enables a workflow.",
        GithubOp::WorkflowsDisable => "Disables a workflow.",
        GithubOp::ReposGet => "Reads one allowlisted repository's metadata.",
        GithubOp::ReposList => {
            "Lists an allowlisted organisation's repositories, filtered to the source allowlist."
        }
        GithubOp::RepoTree => "Reads one allowlisted repository's recursive tree at a ref or sha.",
        GithubOp::RepoContents => {
            "Reads a file or directory listing from an allowlisted repository at an optional ref."
        }
        GithubOp::CodeSearch => {
            "Searches code inside one allowlisted repository with bounded results. Other scope qualifiers and boolean operators are refused, and total_count is null when the page has no match."
        }
        GithubOp::CommitsChecks => {
            "Reads a commit's check runs and combined status with a three-valued verdict."
        }
        GithubOp::PullsMarkReady => "Marks a draft pull request ready for review.",
        GithubOp::PullsReviewsList => "Lists a pull request's reviews, bounded and paged.",
        GithubOp::PullsReviewCommentsList => {
            "Lists a pull request's review comments with file and line anchors, bounded and paged."
        }
        GithubOp::PullsReviewThreadsList => {
            "Lists a pull request's review threads with file/line anchors, comments and resolved \
             state."
        }
        GithubOp::PullsReviewThreadReply => {
            "Replies to a review thread or review comment and returns the updated thread read back \
             from GitHub."
        }
        GithubOp::PullsReviewThreadResolve => {
            "Resolves a review thread and returns the updated thread read back from GitHub."
        }
        GithubOp::PullsReviewThreadUnresolve => {
            "Unresolves a review thread and returns the updated thread read back from GitHub."
        }
        GithubOp::PullsReviewersRequest => {
            "Requests or re-requests reviewers on a pull request and returns the read-back state."
        }
        GithubOp::PullsAssigneesAdd => {
            "Adds assignees to a pull request and returns the read-back state."
        }
        GithubOp::PullsAssigneesRemove => {
            "Removes assignees from a pull request and returns the read-back state."
        }
        GithubOp::PullsLabelsAdd => {
            "Adds labels to a pull request and returns the read-back state."
        }
        GithubOp::PullsLabelsRemove => {
            "Removes labels from a pull request and returns the read-back state."
        }
        GithubOp::PullsConvertDraft => "Converts a pull request to draft.",
        GithubOp::PullsAutoMergeEnable => {
            "Enables auto-merge on a pull request with an optional merge method and returns the \
             resulting state; a repository without auto-merge is a typed error."
        }
        GithubOp::PullsAutoMergeDisable => {
            "Disables auto-merge on a pull request and returns the resulting state."
        }
        GithubOp::PullsMergeQueueEnqueue => {
            "Enqueues a pull request on the merge queue and returns the resulting state."
        }
        GithubOp::PullsMergeQueueDequeue => {
            "Dequeues a pull request from the merge queue and returns the resulting state."
        }
        GithubOp::PullsMergeState => {
            "Reads a pull request's merge state, mergeability and merge fields."
        }
        GithubOp::PullsUpdateBranch => {
            "Updates a pull request's branch from its base branch and returns the new head sha."
        }
        GithubOp::PullsClose => "Closes a pull request.",
        GithubOp::PullsReopen => "Reopens a closed pull request.",
        GithubOp::IssuesReopen => "Reopens a closed issue.",
        GithubOp::ChecksAnnotationsList => {
            "Lists check-run annotations for a check run or every bounded check run of a commit."
        }
        GithubOp::ActionsRunsJobsGet => {
            "Reads an Actions workflow run's jobs and step details, bounded and paged."
        }
        GithubOp::ActionsArtifactsList => {
            "Lists workflow artifacts for an Actions run or the repository, bounded."
        }
        GithubOp::ActionsArtifactDownload => {
            "Downloads one part of a workflow artifact's zip archive as base64 (at most 1 MiB); \
             continue at next_offset while truncated. To read a file in the archive use \
             actions_artifact_file_get."
        }
        GithubOp::TagsList => "Lists repository tags, bounded and paged.",
        GithubOp::TagsCreate => "Creates a tag ref at a commit sha and returns the read-back ref.",
        GithubOp::ReleasesList => {
            "Lists repository releases with bounded bodies, bounded and paged."
        }
        GithubOp::ReleasesCreate => {
            "Creates a release with a bounded body and returns the read-back release."
        }
        GithubOp::RulesetsList => "Lists repository rulesets, bounded.",
        GithubOp::RulesetsGet => {
            "Reads one ruleset with its required checks, required approvals, allowed merge methods \
             and auto-merge setting."
        }
        GithubOp::BranchProtectionGet => {
            "Reads branch protection with required checks, required approvals, allowed merge \
             methods and auto-merge setting."
        }
        GithubOp::ActionsJobLogs => {
            "Reads one Actions job's log as plain text: the newest lines, or the lines matching a literal or regular-expression pattern with context. The whole log is searched, not only the tail. Credentials are redacted and omitted or clipped lines are counted. Get job ids and conclusions from actions_runs_jobs_get."
        }
        GithubOp::ActionsArtifactFileGet => {
            "Lists the files inside a workflow artifact, or with path returns one of them: text as is, other content as base64, continuing at next_offset while truncated. Archives over 32 MiB and files over 16 MiB are refused."
        }
        GithubOp::ActionsArtifactExtract => {
            "Writes one file of a workflow artifact into a workspace as a new revision and returns that revision; an existing file at the path is replaced. Archives over 32 MiB and files over 16 MiB are refused. GitHub itself is only read."
        }
        GithubOp::IssuesSubIssuesList => {
            "Lists the sub-issues of an issue that are in repo, in their order, with number, title and state. Children in other repositories are left out."
        }
        GithubOp::IssuesSubIssuesAdd => {
            "Links an existing issue as a sub-issue of issue_number. Both issues must be in repo; a child that already has a parent is refused by GitHub."
        }
        GithubOp::IssuesSubIssuesRemove => {
            "Unlinks a sub-issue from issue_number. The issue itself is kept."
        }
        GithubOp::ActionsRunsRerunFailed => {
            "Re-runs only the failed jobs of an Actions workflow run and the jobs that depend on them, optionally enabling debug logging. Jobs that passed are kept."
        }
        GithubOp::IssuesSearch => {
            "Searches the issues of repo by text and narrowing qualifiers, and returns a bounded page of summaries. The search never leaves repo."
        }
        GithubOp::PullsSearch => {
            "Searches the pull requests of repo by text and narrowing qualifiers, and returns a bounded page of summaries. The search never leaves repo."
        }
        GithubOp::ProjectsItemsList => {
            "Lists the issues and pull requests of repo on a Projects v2 project with their field values, optionally only those where project_field has project_value. Continue with next_cursor: a page can hold fewer items than asked for. Needs the organization permission Projects (read)."
        }
        GithubOp::ProjectsItemFieldSet => {
            "Sets one single-select field, such as Status, of an issue or pull request of repo that is already on the project, and returns the previous value. An unknown option is refused with the valid ones. Needs the organization permission Projects (read and write)."
        }
        GithubOp::IssuesCommentEdit => {
            "Replaces the body of an issue or pull request conversation comment. Only comments written by this GitHub App can be edited."
        }
        GithubOp::IssuesCommentDelete => {
            "Deletes an issue or pull request conversation comment for good. Only comments written by this GitHub App can be deleted."
        }
        GithubOp::IssuesCommentsList => {
            "Lists the conversation comments of an issue or pull request, oldest first, with id, author, times and body. A page returns at most 256 KiB of comment text; shortened bodies are marked, and per_page 1 returns any comment whole. For a pull request, pass its number as issue_number."
        }
    }
}

fn op_description(op: GithubOp) -> String {
    let access = match op.access() {
        GithubAccess::Read if op == GithubOp::ActionsArtifactExtract => {
            "Writes the workspace: the repository must be on the source allowlist (CODING_SOURCE_REPOS)."
        }
        GithubAccess::Read => {
            "Read-only: the repository must be on the source allowlist (CODING_SOURCE_REPOS)."
        }
        GithubAccess::Write => {
            "Write: the repository must be on the output allowlist (CODING_OUTPUT_REPOS); \
             protected default branches are refused before any GitHub call."
        }
        GithubAccess::Admin => {
            "Elevated write: the repository must be on the admin allowlist \
             (CODING_GITHUB_ADMIN_REPOS, falling back to CODING_OUTPUT_REPOS); protected default \
             branches are refused before any GitHub call."
        }
    };
    format!("{} {access}", op_intent(op))
}

fn optional_list(values: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    if values.contains_key(key) {
        Some(build::string_list(values, key))
    } else {
        None
    }
}

fn parse_enum_opt<T: serde::de::DeserializeOwned>(
    values: &Map<String, Value>,
    key: &str,
) -> Result<Option<T>, ActionError> {
    let Some(raw) = build::string(values, key) else {
        return Ok(None);
    };
    serde_json::from_value::<T>(Value::String(raw))
        .map(Some)
        .map_err(|error| ActionError::field(key, format!("invalid {key}: {error}")))
}

fn parse_changes(values: &Map<String, Value>) -> Result<Option<Vec<FileChange>>, ActionError> {
    let Some(raw) = build::string(values, "changes") else {
        return Ok(None);
    };
    serde_json::from_str::<Vec<FileChange>>(&raw)
        .map(Some)
        .map_err(|error| {
            ActionError::field("changes", format!("invalid file change list: {error}"))
        })
}

fn parse_inputs(
    values: &Map<String, Value>,
) -> Result<Option<BTreeMap<String, String>>, ActionError> {
    let Some(raw) = build::string(values, "inputs") else {
        return Ok(None);
    };
    serde_json::from_str::<BTreeMap<String, String>>(&raw)
        .map(Some)
        .map_err(|error| ActionError::field("inputs", format!("invalid inputs object: {error}")))
}

#[allow(clippy::too_many_lines)] // reason: one typed request constructed from flat catalog fields.
fn build_with(op: GithubOp, values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = GithubRequest {
        op,
        repo: build::string(values, "repo").unwrap_or_default(),
        owner: build::string(values, "owner"),
        issue_number: build::u32_field(values, "issue_number")?,
        pull_number: build::u32_field(values, "pull_number")?,
        milestone_number: build::u32_field(values, "milestone_number")?,
        run_id: build::u64_field(values, "run_id")?,
        workflow_id: build::string(values, "workflow_id"),
        title: build::string(values, "title"),
        body: build::string(values, "body"),
        description: build::string(values, "description"),
        due_on: build::string(values, "due_on"),
        message: build::string(values, "message"),
        commit_title: build::string(values, "commit_title"),
        commit_message: build::string(values, "commit_message"),
        state: parse_enum_opt::<GithubState>(values, "state")?,
        labels: optional_list(values, "labels"),
        assignees: optional_list(values, "assignees"),
        assignee: build::string(values, "assignee"),
        clear_milestone: build::boolean(values, "clear_milestone"),
        branch: build::string(values, "branch"),
        base: build::string(values, "base"),
        head: build::string(values, "head"),
        sha: build::string(values, "sha"),
        path: build::string(values, "path"),
        query: build::string(values, "query"),
        git_ref: build::string(values, "ref"),
        head_sha: build::string(values, "head_sha"),
        page: build::u32_field(values, "page")?,
        per_page: build::u32_field(values, "per_page")?,
        status: build::string(values, "status"),
        event: build::string(values, "event"),
        draft: build::boolean(values, "draft"),
        review_event: parse_enum_opt::<ReviewEvent>(values, "review_event")?,
        merge_method: parse_enum_opt::<MergeMethod>(values, "merge_method")?,
        expected_checks: build::u32_field(values, "expected_checks")?,
        required_checks: optional_list(values, "required_checks"),
        changes: parse_changes(values)?,
        inputs: parse_inputs(values)?,
        enable_debug_logging: build::boolean(values, "enable_debug_logging"),
        reviewers: optional_list(values, "reviewers"),
        comment_id: build::u64_field(values, "comment_id")?,
        thread_id: build::string(values, "thread_id"),
        check_run_id: build::u64_field(values, "check_run_id")?,
        artifact_id: build::u64_field(values, "artifact_id")?,
        ruleset_id: build::u64_field(values, "ruleset_id")?,
        tag: build::string(values, "tag"),
        prerelease: build::boolean(values, "prerelease"),
        target_commitish: build::string(values, "target_commitish"),
        expected_head_sha: build::string(values, crate::github_gateway::FIELD_EXPECTED_HEAD_SHA),
        max_bytes: build::u32_field(values, "max_bytes")?,
        job_id: build::u64_field(values, "job_id")?,
        tail_lines: build::u32_field(values, "tail_lines")?,
        pattern: build::string(values, "pattern"),
        regex: build::boolean(values, "regex"),
        ignore_case: build::boolean(values, "ignore_case"),
        context_lines: build::u32_field(values, "context_lines")?,
        offset: build::u64_field(values, "offset")?,
        workspace_id: build::string(values, "workspace_id"),
        workspace_path: build::string(values, "workspace_path"),
        expected_revision: build::i64_field(values, "expected_revision")?,
        sub_issue_number: build::u32_field(values, "sub_issue_number")?,
        project_number: build::u32_field(values, "project_number")?,
        project_field: build::string(values, "project_field"),
        project_value: build::string(values, "project_value"),
        cursor: build::string(values, "cursor"),
    };
    let body = serde_json::to_value(&request)
        .map_err(|error| ActionError::new(format!("serialize github request: {error}")))?;
    Ok(ActionRequest {
        method: GATEWAY_ENDPOINT.method,
        path: GATEWAY_ENDPOINT.path,
        body,
    })
}

macro_rules! gateway_ops {
    ($($variant:ident => $name:ident),+ $(,)?) => {
        $(
            fn $name(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
                build_with(GithubOp::$variant, values)
            }
        )+

        fn builder_for(op: GithubOp) -> ActionBuilder {
            match op {
                $(GithubOp::$variant => $name,)+
            }
        }
    };
}

gateway_ops! {
    IssuesCreate => build_issues_create,
    IssuesGet => build_issues_get,
    IssuesList => build_issues_list,
    IssuesUpdate => build_issues_update,
    IssuesComment => build_issues_comment,
    IssuesClose => build_issues_close,
    IssuesLabelsAdd => build_issues_labels_add,
    IssuesLabelsRemove => build_issues_labels_remove,
    IssuesAssigneesAdd => build_issues_assignees_add,
    IssuesAssigneesRemove => build_issues_assignees_remove,
    IssuesMilestonesList => build_issues_milestones_list,
    IssuesMilestonesCreate => build_issues_milestones_create,
    BranchesList => build_branches_list,
    BranchesGet => build_branches_get,
    BranchesCreate => build_branches_create,
    BranchesClaim => build_branches_claim,
    BranchesDelete => build_branches_delete,
    CommitsGet => build_commits_get,
    CommitsFiles => build_commits_files,
    CommitsCompare => build_commits_compare,
    CommitsCreateFileChanges => build_commits_create_file_changes,
    PullsCreate => build_pulls_create,
    PullsGet => build_pulls_get,
    PullsFiles => build_pulls_files,
    PullsList => build_pulls_list,
    PullsListFiles => build_pulls_list_files,
    PullsCommitsList => build_pulls_commits_list,
    PullsUpdate => build_pulls_update,
    PullsReview => build_pulls_review,
    PullsComment => build_pulls_comment,
    PullsChecks => build_pulls_checks,
    PullsMerge => build_pulls_merge,
    ActionsRunsList => build_actions_runs_list,
    ActionsRunsGet => build_actions_runs_get,
    ActionsRunsLogs => build_actions_runs_logs,
    ActionsRunsRerun => build_actions_runs_rerun,
    ActionsRunsCancel => build_actions_runs_cancel,
    WorkflowsList => build_workflows_list,
    WorkflowsDispatch => build_workflows_dispatch,
    WorkflowsEnable => build_workflows_enable,
    WorkflowsDisable => build_workflows_disable,
    ReposGet => build_repos_get,
    ReposList => build_repos_list,
    RepoTree => build_repo_tree,
    RepoContents => build_repo_contents,
    CodeSearch => build_code_search,
    CommitsChecks => build_commits_checks,
    PullsMarkReady => build_pulls_mark_ready,
    PullsReviewsList => build_pulls_reviews_list,
    PullsReviewCommentsList => build_pulls_review_comments_list,
    PullsReviewThreadsList => build_pulls_review_threads_list,
    PullsReviewThreadReply => build_pulls_review_thread_reply,
    PullsReviewThreadResolve => build_pulls_review_thread_resolve,
    PullsReviewThreadUnresolve => build_pulls_review_thread_unresolve,
    PullsReviewersRequest => build_pulls_reviewers_request,
    PullsAssigneesAdd => build_pulls_assignees_add,
    PullsAssigneesRemove => build_pulls_assignees_remove,
    PullsLabelsAdd => build_pulls_labels_add,
    PullsLabelsRemove => build_pulls_labels_remove,
    PullsConvertDraft => build_pulls_convert_draft,
    PullsAutoMergeEnable => build_pulls_auto_merge_enable,
    PullsAutoMergeDisable => build_pulls_auto_merge_disable,
    PullsMergeQueueEnqueue => build_pulls_merge_queue_enqueue,
    PullsMergeQueueDequeue => build_pulls_merge_queue_dequeue,
    PullsMergeState => build_pulls_merge_state,
    PullsUpdateBranch => build_pulls_update_branch,
    PullsClose => build_pulls_close,
    PullsReopen => build_pulls_reopen,
    IssuesReopen => build_issues_reopen,
    ChecksAnnotationsList => build_checks_annotations_list,
    ActionsRunsJobsGet => build_actions_runs_jobs_get,
    ActionsArtifactsList => build_actions_artifacts_list,
    ActionsArtifactDownload => build_actions_artifact_download,
    TagsList => build_tags_list,
    TagsCreate => build_tags_create,
    ReleasesList => build_releases_list,
    ReleasesCreate => build_releases_create,
    RulesetsList => build_rulesets_list,
    RulesetsGet => build_rulesets_get,
    BranchProtectionGet => build_branch_protection_get,
    ActionsJobLogs => build_actions_job_logs,
    ActionsArtifactFileGet => build_actions_artifact_file_get,
    ActionsArtifactExtract => build_actions_artifact_extract,
    IssuesSubIssuesList => build_issues_sub_issues_list,
    IssuesSubIssuesAdd => build_issues_sub_issues_add,
    IssuesSubIssuesRemove => build_issues_sub_issues_remove,
    ActionsRunsRerunFailed => build_actions_runs_rerun_failed,
    IssuesSearch => build_issues_search,
    PullsSearch => build_pulls_search,
    ProjectsItemsList => build_projects_items_list,
    ProjectsItemFieldSet => build_projects_item_field_set,
    IssuesCommentEdit => build_issues_comment_edit,
    IssuesCommentDelete => build_issues_comment_delete,
    IssuesCommentsList => build_issues_comments_list,
}

fn entry(op: GithubOp) -> ActionEntry {
    let mut entry = ActionEntry::new(
        format!("github.gateway.{}", op.as_str()),
        ActionGroup::Github,
        op_title(op),
        op_description(op),
        ExecutionTarget::Github,
        ActionBinding::Gateway(op),
        GATEWAY_ENDPOINT,
        builder_for(op),
    )
    .fields(fields(op));
    if op != GithubOp::ReposList {
        entry = entry.requires_repo();
    }
    if op.access() != GithubAccess::Read || op == GithubOp::ActionsArtifactExtract {
        entry = entry.destructive();
    }
    entry
}

/// Every typed GitHub gateway operation, one entry per [`ALL_OPS`] variant.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    let mut entries: Vec<ActionEntry> = ALL_OPS
        .into_iter()
        .filter(|op| {
            !matches!(
                op,
                GithubOp::RepoTree
                    | GithubOp::RepoContents
                    | GithubOp::CodeSearch
                    | GithubOp::CommitsChecks
                    | GithubOp::PullsMarkReady
            )
        })
        .map(entry)
        .collect();
    entries.extend(crate::action_catalog::git::gateway_entries());
    entries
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
                FieldKind::String | FieldKind::Path | FieldKind::Ref | FieldKind::Symbol => {
                    json!("example")
                }
                FieldKind::Text => match field.name {
                    "changes" => json!("[]"),
                    "inputs" => json!("{}"),
                    _ => json!("example"),
                },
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
                FieldKind::Snippet => json!("fn main() {}"),
            };
            values.insert(field.name.to_owned(), value);
        }
        values
    }

    #[test]
    fn every_gateway_entry_builds_a_typed_request_for_its_endpoint() {
        let entries = entries();
        assert_eq!(entries.len(), ALL_OPS.len());
        for entry in &entries {
            let values = sample(entry);
            let request = entry
                .build_request(&values)
                .unwrap_or_else(|error| panic!("{} builder failed: {error}", entry.id));
            assert_eq!(request.method, "POST", "{}", entry.id);
            assert_eq!(request.path, "/api/github", "{}", entry.id);
            let parsed: GithubRequest = serde_json::from_value(request.body.clone())
                .unwrap_or_else(|error| {
                    panic!("{} body is not a GithubRequest: {error}", entry.id)
                });
            let ActionBinding::Gateway(op) = entry.binding else {
                panic!("{} is not bound to a gateway op", entry.id);
            };
            assert_eq!(parsed.op, op, "{} op mismatch", entry.id);
        }
    }

    #[test]
    fn typed_enum_and_json_fields_deserialize_into_the_request() {
        let review = crate::action_catalog::find("github.gateway.pulls_review").expect("entry");
        let built = review
            .build_request(
                &json!({
                    "repo": "acme/app",
                    "pull_number": 3,
                    "review_event": "request_changes",
                    "body": "please fix"
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        let parsed: GithubRequest = serde_json::from_value(built.body).expect("request");
        assert_eq!(parsed.review_event, Some(ReviewEvent::RequestChanges));

        let merge = crate::action_catalog::find("github.gateway.pulls_merge").expect("entry");
        let built = merge
            .build_request(
                &json!({
                    "repo": "acme/app",
                    "pull_number": 4,
                    "merge_method": "squash"
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        let parsed: GithubRequest = serde_json::from_value(built.body).expect("request");
        assert_eq!(parsed.merge_method, Some(MergeMethod::Squash));

        let commit = crate::action_catalog::find("github.gateway.commits_create_file_changes")
            .expect("entry");
        let built = commit
            .build_request(&json!({
                "repo": "acme/app",
                "branch": "feature/x",
                "message": "update files",
                "changes": "[{\"path\":\"a.txt\",\"content\":\"hi\"},{\"path\":\"b.txt\",\"delete\":true}]"
            })
            .as_object()
            .expect("object")
            .clone())
            .expect("build");
        let parsed: GithubRequest = serde_json::from_value(built.body).expect("request");
        let changes = parsed.changes.expect("changes");
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].path, "a.txt");
        assert!(changes[1].delete);

        let dispatch =
            crate::action_catalog::find("github.gateway.workflows_dispatch").expect("entry");
        let built = dispatch
            .build_request(
                &json!({
                    "repo": "acme/app",
                    "workflow_id": "ci.yml",
                    "ref": "main",
                    "inputs": "{\"env\":\"staging\"}"
                })
                .as_object()
                .expect("object")
                .clone(),
            )
            .expect("build");
        let parsed: GithubRequest = serde_json::from_value(built.body).expect("request");
        assert_eq!(
            parsed
                .inputs
                .expect("inputs")
                .get("env")
                .map(String::as_str),
            Some("staging")
        );

        let repos = crate::action_catalog::find("github.gateway.repos_list").expect("entry");
        let built = repos
            .build_request(
                &json!({"owner": "acme"})
                    .as_object()
                    .expect("object")
                    .clone(),
            )
            .expect("build");
        let parsed: GithubRequest = serde_json::from_value(built.body).expect("request");
        assert_eq!(parsed.owner.as_deref(), Some("acme"));
        assert_eq!(parsed.repo, "");
    }
}
