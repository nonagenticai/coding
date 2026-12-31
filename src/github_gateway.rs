//! The typed server-side GitHub gateway behind `POST /api/github`.
//!
//! One closed `op` enum selects an operation over the GitHub REST API. The caller never supplies
//! a URL, a token or a host: this module builds the path, validates the bounded inputs, checks the
//! allowlist before any GitHub call, refuses default-branch writes, and authenticates every
//! request with the GitHub App's installation token. Public and private repositories are both
//! writable once their owner/repo is on the output allowlist. The token lives only
//! in this server process and is never handed to a sandbox.
//!
//! Authorities:
//!
//! * Reads (`CODING_SOURCE_REPOS`) — the repository must be on the read allowlist.
//! * Writes (`CODING_OUTPUT_REPOS`) — branch, issue, label, commit and PR writes.
//! * Elevated writes (`CODING_GITHUB_ADMIN_REPOS`) — merge and workflow control when that list
//!   is configured; when it is empty they fall back to `CODING_OUTPUT_REPOS`.
//!
//! Errors keep the service's one envelope. A GitHub 401/403 is `github_permission_denied` (403),
//! a GitHub 404 is `github_not_found` (404), and every other upstream failure is
//! `github_api_error` (retryable on 5xx, 429, transport failures and an exhausted rate limit).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use utoipa::ToSchema;

mod artifact;
mod comments;
mod foreign_repos;
mod job_log;
mod projects;
mod search;
mod signoff;
mod sub_issues;

use self::signoff::create_signed_off_commit;
use crate::allowlist::{GITHUB_ADMIN_REPOS_ENV, OUTPUT_REPOS_ENV, SOURCE_REPOS_ENV, repo_allowed};
use crate::error::AppError;
use crate::github_app::GitHubApp;

/// Largest issue/PR title accepted.
pub const MAX_TITLE_BYTES: usize = 256;
/// Largest issue/PR/comment body accepted (GitHub's own cap).
pub const MAX_BODY_BYTES: usize = 65_536;
/// Largest commit message accepted.
pub const MAX_COMMIT_MESSAGE_BYTES: usize = 10_000;
/// Largest milestone description accepted.
pub const MAX_DESCRIPTION_BYTES: usize = 1_000;
/// Largest ISO-8601 milestone due date accepted.
pub const MAX_DUE_ON_BYTES: usize = 40;
/// Largest label set accepted on one request.
pub const MAX_LABELS: usize = 50;
/// Largest label name accepted.
pub const MAX_LABEL_BYTES: usize = 50;
/// Largest assignee set accepted on one request.
pub const MAX_ASSIGNEES: usize = 10;
/// Largest `required_checks` set accepted.
pub const MAX_REQUIRED_CHECKS: usize = 50;
/// Largest file-change batch accepted by `commits_create_file_changes`.
pub const MAX_CHANGES: usize = 100;
/// Request field that guards `commits_create_file_changes` against lost updates.
pub const FIELD_EXPECTED_HEAD_SHA: &str = "expected_head_sha";
/// Feature token `GET /api/capabilities` advertises for the guarded file-change commit.
pub const FEATURE_COMMITS_CREATE_FILE_CHANGES_EXPECTED_HEAD_SHA: &str =
    "commits_create_file_changes.expected_head_sha";
/// Every GitHub gateway contract feature this build enforces, advertised by
/// `GET /api/capabilities` under `github_gateway_features`.
pub const GITHUB_GATEWAY_FEATURES: &[&str] =
    &[FEATURE_COMMITS_CREATE_FILE_CHANGES_EXPECTED_HEAD_SHA];
/// Largest relative path accepted in a file change.
pub const MAX_CHANGE_PATH_BYTES: usize = 512;
/// Largest single file content accepted in a file change.
pub const MAX_CHANGE_BYTES: usize = 512 * 1024;
/// Largest total content accepted across one file-change batch.
pub const MAX_TOTAL_CHANGE_BYTES: usize = 1024 * 1024;
/// Largest workflow id / filename accepted.
pub const MAX_WORKFLOW_ID_BYTES: usize = 200;
/// Largest workflow dispatch input map accepted.
pub const MAX_WORKFLOW_INPUTS: usize = 20;
/// Largest action-log archive accepted and returned (base64 in the JSON response).
pub const MAX_LOG_BYTES: usize = 8 * 1024 * 1024;
/// Largest `page` number accepted.
pub const MAX_PAGE: u32 = 10_000;
/// Largest `per_page` accepted (GitHub's own cap).
pub const MAX_PER_PAGE: u32 = 100;
/// Largest `expected_checks` floor accepted.
pub const MAX_EXPECTED_CHECKS: u32 = 1_000;
/// Largest changed-file list returned by a bounded diff read (`commits_files`, `pulls_files`,
/// `commits_compare`).
pub const MAX_DIFF_FILES: usize = 100;
/// Largest patch text kept for one file by a bounded diff read.
pub const MAX_PATCH_BYTES: usize = 4_096;
/// Largest total patch text kept across one bounded diff read.
pub const MAX_TOTAL_PATCH_BYTES: usize = 128 * 1024;
/// Largest commit list returned by `pulls_commits_list` or `commits_compare`.
pub const MAX_COMMITS_LIST: usize = 100;
/// Largest commit message kept where commits are listed or repeated in another answer. Reading one
/// commit (`commits_get`, or the head in `POST /api/git/status`) returns the whole message.
pub const MAX_COMMIT_SUMMARY_BYTES: usize = 256;
/// Largest code-search query accepted.
pub const MAX_CODE_QUERY_BYTES: usize = 256;
/// Largest number of tree entries returned by `repo_tree`.
pub const MAX_TREE_ENTRIES: usize = 2_000;
/// Largest number of directory entries returned by `repo_contents`.
pub const MAX_CONTENTS_ENTRIES: usize = 500;
/// Largest file content returned by `repo_contents`.
pub const MAX_FILE_CONTENT_BYTES: usize = 512 * 1024;
/// Largest number of code-search items returned by `code_search`.
pub const MAX_SEARCH_ITEMS: usize = 100;
/// Largest number of CI check runs / Actions runs returned by `ci_snapshot`.
pub const MAX_CI_RUNS: usize = 200;
/// Largest reviewer list accepted on one request.
pub const MAX_REVIEWERS: usize = 15;
/// Largest number of review threads returned by `pulls_review_threads_list`.
pub const MAX_REVIEW_THREADS: usize = 200;
/// Largest number of annotations returned by `checks_annotations_list`.
pub const MAX_ANNOTATIONS: usize = 500;
/// Largest number of Actions jobs returned by `actions_runs_jobs_get`.
pub const MAX_ACTION_JOBS: usize = 200;
/// Largest number of steps kept for one Actions job.
pub const MAX_JOB_STEPS: usize = 100;
/// Largest number of workflow artifacts returned by `actions_artifacts_list`.
pub const MAX_ARTIFACTS: usize = 100;
/// Largest part of a workflow artifact returned by one call (base64 in the JSON response).
pub const MAX_ARTIFACT_DOWNLOAD_BYTES: usize = 1024 * 1024;
/// Largest number of tags returned by `tags_list`.
pub const MAX_TAGS: usize = 100;
/// Largest number of releases returned by `releases_list`.
pub const MAX_RELEASES: usize = 50;
/// Largest release body kept in a bounded projection.
pub const MAX_RELEASE_BODY_BYTES: usize = 4_096;
/// Largest number of rulesets returned by `rulesets_list`.
pub const MAX_RULESETS: usize = 100;
/// Largest number of review comments kept for one review thread.
pub const MAX_THREAD_COMMENTS: usize = 100;
/// Largest number of check runs whose annotations are aggregated for one commit.
const MAX_ANNOTATION_CHECK_RUNS: usize = 20;
/// Largest number of pages scanned when looking a review thread up by its comment id.
const MAX_REVIEW_THREAD_LOOKUP_PAGES: u32 = 100;
/// Largest number of check-run pages read when aggregating annotations for one commit.
const MAX_CHECK_RUN_PAGES: u32 = 10;
/// Default commit message of the empty marker commit created by `branches_claim`, before its
/// `Signed-off-by` trailer.
const LANE_MARKER_MESSAGE: &str = "lane: start";

const MAX_REPO_BYTES: usize = 140;
const MAX_REF_BYTES: usize = 255;
const MAX_LOGIN_BYTES: usize = 39;
const MAX_FILTER_BYTES: usize = 64;
const MAX_THREAD_ID_BYTES: usize = 128;
const MAX_WORKFLOW_KEY_BYTES: usize = 64;
const MAX_WORKFLOW_VALUE_BYTES: usize = 256;

const FAILING_CONCLUSIONS: &[&str] = &[
    "failure",
    "timed_out",
    "cancelled",
    "action_required",
    "startup_failure",
    "stale",
];

/// The closed set of operations `POST /api/github` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum GithubOp {
    /// Create an issue.
    #[serde(rename = "issues_create")]
    IssuesCreate,
    /// Read one issue (a pull request number is refused).
    #[serde(rename = "issues_get")]
    IssuesGet,
    /// List issues, excluding pull requests.
    #[serde(rename = "issues_list")]
    IssuesList,
    /// Update an issue's title, body, state, labels, assignees or milestone.
    #[serde(rename = "issues_update")]
    IssuesUpdate,
    /// Post a comment on an issue or pull request.
    #[serde(rename = "issues_comment")]
    IssuesComment,
    /// Close an issue, optionally leaving a comment first.
    #[serde(rename = "issues_close")]
    IssuesClose,
    /// Add labels to an issue.
    #[serde(rename = "issues_labels_add")]
    IssuesLabelsAdd,
    /// Remove labels from an issue.
    #[serde(rename = "issues_labels_remove")]
    IssuesLabelsRemove,
    /// Add assignees to an issue.
    #[serde(rename = "issues_assignees_add")]
    IssuesAssigneesAdd,
    /// Remove assignees from an issue.
    #[serde(rename = "issues_assignees_remove")]
    IssuesAssigneesRemove,
    /// List milestones.
    #[serde(rename = "issues_milestones_list")]
    IssuesMilestonesList,
    /// Create a milestone.
    #[serde(rename = "issues_milestones_create")]
    IssuesMilestonesCreate,
    /// List branches.
    #[serde(rename = "branches_list")]
    BranchesList,
    /// Read one branch.
    #[serde(rename = "branches_get")]
    BranchesGet,
    /// Create a branch from a commit or a base branch.
    #[serde(rename = "branches_create")]
    BranchesCreate,
    /// Claim a lane branch with an empty marker commit; refuses an existing branch.
    #[serde(rename = "branches_claim")]
    BranchesClaim,
    /// Delete a non-default branch.
    #[serde(rename = "branches_delete")]
    BranchesDelete,
    /// Read one commit.
    #[serde(rename = "commits_get")]
    CommitsGet,
    /// List the files changed by a commit with bounded patches.
    #[serde(rename = "commits_files")]
    CommitsFiles,
    /// Compare two refs or commits with a bounded commit and file/patch list.
    #[serde(rename = "commits_compare")]
    CommitsCompare,
    /// Create or update files in one commit on a non-default branch.
    #[serde(rename = "commits_create_file_changes")]
    CommitsCreateFileChanges,
    /// Open a pull request.
    #[serde(rename = "pulls_create")]
    PullsCreate,
    /// Read one pull request.
    #[serde(rename = "pulls_get")]
    PullsGet,
    /// List the changed files of a pull request with bounded patches.
    #[serde(rename = "pulls_files")]
    PullsFiles,
    /// List pull requests.
    #[serde(rename = "pulls_list")]
    PullsList,
    /// List the files changed by a pull request (raw GitHub page).
    #[serde(rename = "pulls_list_files")]
    PullsListFiles,
    /// List the commits in a pull request, paged and bounded.
    #[serde(rename = "pulls_commits_list")]
    PullsCommitsList,
    /// Update a pull request's title, body, state or base.
    #[serde(rename = "pulls_update")]
    PullsUpdate,
    /// Submit a pull request review (approve, request changes, or comment).
    #[serde(rename = "pulls_review")]
    PullsReview,
    /// Comment on a pull request.
    #[serde(rename = "pulls_comment")]
    PullsComment,
    /// Read a pull request's check runs and combined status with a three-valued verdict.
    #[serde(rename = "pulls_checks")]
    PullsChecks,
    /// Merge a pull request.
    #[serde(rename = "pulls_merge")]
    PullsMerge,
    /// List Actions workflow runs.
    #[serde(rename = "actions_runs_list")]
    ActionsRunsList,
    /// Read an Actions run together with its jobs.
    #[serde(rename = "actions_runs_get")]
    ActionsRunsGet,
    /// Read an Actions run's log archive.
    #[serde(rename = "actions_runs_logs")]
    ActionsRunsLogs,
    /// Re-run an Actions workflow run.
    #[serde(rename = "actions_runs_rerun")]
    ActionsRunsRerun,
    /// Cancel an Actions workflow run.
    #[serde(rename = "actions_runs_cancel")]
    ActionsRunsCancel,
    /// List Actions workflows.
    #[serde(rename = "workflows_list")]
    WorkflowsList,
    /// Dispatch a workflow on a ref.
    #[serde(rename = "workflows_dispatch")]
    WorkflowsDispatch,
    /// Enable a workflow.
    #[serde(rename = "workflows_enable")]
    WorkflowsEnable,
    /// Disable a workflow.
    #[serde(rename = "workflows_disable")]
    WorkflowsDisable,
    /// Read one allowlisted repository's metadata.
    #[serde(rename = "repos_get")]
    ReposGet,
    /// List an allowlisted organisation's repositories (filtered to the source allowlist).
    #[serde(rename = "repos_list")]
    ReposList,
    /// Read one allowlisted repository's recursive tree at a ref or sha.
    #[serde(rename = "repo_tree")]
    RepoTree,
    /// Read a file or directory's contents from an allowlisted repository.
    #[serde(rename = "repo_contents")]
    RepoContents,
    /// Search code inside one allowlisted repository.
    #[serde(rename = "code_search")]
    CodeSearch,
    /// Read a commit's check runs and combined status with a three-valued verdict.
    #[serde(rename = "commits_checks")]
    CommitsChecks,
    /// Mark a draft pull request ready for review.
    #[serde(rename = "pulls_mark_ready")]
    PullsMarkReady,
    /// List a pull request's reviews.
    #[serde(rename = "pulls_reviews_list")]
    PullsReviewsList,
    /// List a pull request's review comments.
    #[serde(rename = "pulls_review_comments_list")]
    PullsReviewCommentsList,
    /// List a pull request's review threads with file/line anchors and resolved state.
    #[serde(rename = "pulls_review_threads_list")]
    PullsReviewThreadsList,
    /// Reply to a review comment or review thread.
    #[serde(rename = "pulls_review_thread_reply")]
    PullsReviewThreadReply,
    /// Resolve a review thread.
    #[serde(rename = "pulls_review_thread_resolve")]
    PullsReviewThreadResolve,
    /// Unresolve a review thread.
    #[serde(rename = "pulls_review_thread_unresolve")]
    PullsReviewThreadUnresolve,
    /// Request (or re-request) reviewers on a pull request.
    #[serde(rename = "pulls_reviewers_request")]
    PullsReviewersRequest,
    /// Add assignees to a pull request.
    #[serde(rename = "pulls_assignees_add")]
    PullsAssigneesAdd,
    /// Remove assignees from a pull request.
    #[serde(rename = "pulls_assignees_remove")]
    PullsAssigneesRemove,
    /// Add labels to a pull request.
    #[serde(rename = "pulls_labels_add")]
    PullsLabelsAdd,
    /// Remove labels from a pull request.
    #[serde(rename = "pulls_labels_remove")]
    PullsLabelsRemove,
    /// Convert a pull request to draft.
    #[serde(rename = "pulls_convert_draft")]
    PullsConvertDraft,
    /// Enable auto-merge on a pull request.
    #[serde(rename = "pulls_auto_merge_enable")]
    PullsAutoMergeEnable,
    /// Disable auto-merge on a pull request.
    #[serde(rename = "pulls_auto_merge_disable")]
    PullsAutoMergeDisable,
    /// Enqueue a pull request on the merge queue.
    #[serde(rename = "pulls_merge_queue_enqueue")]
    PullsMergeQueueEnqueue,
    /// Remove a pull request from the merge queue.
    #[serde(rename = "pulls_merge_queue_dequeue")]
    PullsMergeQueueDequeue,
    /// Read a pull request's merge state and mergeability.
    #[serde(rename = "pulls_merge_state")]
    PullsMergeState,
    /// Update a pull request's branch from its base branch.
    #[serde(rename = "pulls_update_branch")]
    PullsUpdateBranch,
    /// Close a pull request.
    #[serde(rename = "pulls_close")]
    PullsClose,
    /// Reopen a closed pull request.
    #[serde(rename = "pulls_reopen")]
    PullsReopen,
    /// Reopen a closed issue.
    #[serde(rename = "issues_reopen")]
    IssuesReopen,
    /// List check-run annotations for a check run or a commit.
    #[serde(rename = "checks_annotations_list")]
    ChecksAnnotationsList,
    /// Read an Actions run's jobs and step details.
    #[serde(rename = "actions_runs_jobs_get")]
    ActionsRunsJobsGet,
    /// List workflow artifacts for an Actions run or the repository.
    #[serde(rename = "actions_artifacts_list")]
    ActionsArtifactsList,
    /// Download one workflow artifact, byte-capped and reporting truncation.
    #[serde(rename = "actions_artifact_download")]
    ActionsArtifactDownload,
    /// List repository tags.
    #[serde(rename = "tags_list")]
    TagsList,
    /// Create a tag ref at a commit sha.
    #[serde(rename = "tags_create")]
    TagsCreate,
    /// List repository releases.
    #[serde(rename = "releases_list")]
    ReleasesList,
    /// Create a release and return the read-back release.
    #[serde(rename = "releases_create")]
    ReleasesCreate,
    /// List repository rulesets.
    #[serde(rename = "rulesets_list")]
    RulesetsList,
    /// Read one ruleset with its required checks and approvals summary.
    #[serde(rename = "rulesets_get")]
    RulesetsGet,
    /// Read branch protection with required checks, approvals and merge settings.
    #[serde(rename = "branch_protection_get")]
    BranchProtectionGet,
    /// Read one Actions job's log as text: a bounded tail, optionally filtered by a pattern.
    #[serde(rename = "actions_job_logs")]
    ActionsJobLogs,
    /// List the files in a workflow artifact, or read one of them.
    #[serde(rename = "actions_artifact_file_get")]
    ActionsArtifactFileGet,
    /// Write one file of a workflow artifact into a workspace.
    #[serde(rename = "actions_artifact_extract")]
    ActionsArtifactExtract,
    /// List the sub-issues of an issue.
    #[serde(rename = "issues_sub_issues_list")]
    IssuesSubIssuesList,
    /// Make an issue a sub-issue of another issue in the repository.
    #[serde(rename = "issues_sub_issues_add")]
    IssuesSubIssuesAdd,
    /// Unlink a sub-issue from its parent issue.
    #[serde(rename = "issues_sub_issues_remove")]
    IssuesSubIssuesRemove,
    /// Re-run only the failed jobs of a workflow run and the jobs that depend on them.
    #[serde(rename = "actions_runs_rerun_failed")]
    ActionsRunsRerunFailed,
    /// Search the issues of the repository by text.
    #[serde(rename = "issues_search")]
    IssuesSearch,
    /// Search the pull requests of the repository by text.
    #[serde(rename = "pulls_search")]
    PullsSearch,
    /// List the items of a Projects v2 project that belong to the repository.
    #[serde(rename = "projects_items_list")]
    ProjectsItemsList,
    /// Set a single-select field of an issue or pull request on a Projects v2 project.
    #[serde(rename = "projects_item_field_set")]
    ProjectsItemFieldSet,
    /// Replace the body of an issue or pull request comment this App wrote.
    #[serde(rename = "issues_comment_edit")]
    IssuesCommentEdit,
    /// Delete an issue or pull request comment this App wrote.
    #[serde(rename = "issues_comment_delete")]
    IssuesCommentDelete,
    /// List the conversation comments of one issue or pull request.
    #[serde(rename = "issues_comments_list")]
    IssuesCommentsList,
}

/// Every [`GithubOp`], in declaration order.
pub const ALL_OPS: [GithubOp; 94] = [
    GithubOp::IssuesCreate,
    GithubOp::IssuesGet,
    GithubOp::IssuesList,
    GithubOp::IssuesUpdate,
    GithubOp::IssuesComment,
    GithubOp::IssuesClose,
    GithubOp::IssuesLabelsAdd,
    GithubOp::IssuesLabelsRemove,
    GithubOp::IssuesAssigneesAdd,
    GithubOp::IssuesAssigneesRemove,
    GithubOp::IssuesMilestonesList,
    GithubOp::IssuesMilestonesCreate,
    GithubOp::BranchesList,
    GithubOp::BranchesGet,
    GithubOp::BranchesCreate,
    GithubOp::BranchesClaim,
    GithubOp::BranchesDelete,
    GithubOp::CommitsGet,
    GithubOp::CommitsFiles,
    GithubOp::CommitsCompare,
    GithubOp::CommitsCreateFileChanges,
    GithubOp::PullsCreate,
    GithubOp::PullsGet,
    GithubOp::PullsFiles,
    GithubOp::PullsList,
    GithubOp::PullsListFiles,
    GithubOp::PullsCommitsList,
    GithubOp::PullsUpdate,
    GithubOp::PullsReview,
    GithubOp::PullsComment,
    GithubOp::PullsChecks,
    GithubOp::PullsMerge,
    GithubOp::ActionsRunsList,
    GithubOp::ActionsRunsGet,
    GithubOp::ActionsRunsLogs,
    GithubOp::ActionsRunsRerun,
    GithubOp::ActionsRunsCancel,
    GithubOp::WorkflowsList,
    GithubOp::WorkflowsDispatch,
    GithubOp::WorkflowsEnable,
    GithubOp::WorkflowsDisable,
    GithubOp::ReposGet,
    GithubOp::ReposList,
    GithubOp::RepoTree,
    GithubOp::RepoContents,
    GithubOp::CodeSearch,
    GithubOp::CommitsChecks,
    GithubOp::PullsMarkReady,
    GithubOp::PullsReviewsList,
    GithubOp::PullsReviewCommentsList,
    GithubOp::PullsReviewThreadsList,
    GithubOp::PullsReviewThreadReply,
    GithubOp::PullsReviewThreadResolve,
    GithubOp::PullsReviewThreadUnresolve,
    GithubOp::PullsReviewersRequest,
    GithubOp::PullsAssigneesAdd,
    GithubOp::PullsAssigneesRemove,
    GithubOp::PullsLabelsAdd,
    GithubOp::PullsLabelsRemove,
    GithubOp::PullsConvertDraft,
    GithubOp::PullsAutoMergeEnable,
    GithubOp::PullsAutoMergeDisable,
    GithubOp::PullsMergeQueueEnqueue,
    GithubOp::PullsMergeQueueDequeue,
    GithubOp::PullsMergeState,
    GithubOp::PullsUpdateBranch,
    GithubOp::PullsClose,
    GithubOp::PullsReopen,
    GithubOp::IssuesReopen,
    GithubOp::ChecksAnnotationsList,
    GithubOp::ActionsRunsJobsGet,
    GithubOp::ActionsArtifactsList,
    GithubOp::ActionsArtifactDownload,
    GithubOp::TagsList,
    GithubOp::TagsCreate,
    GithubOp::ReleasesList,
    GithubOp::ReleasesCreate,
    GithubOp::RulesetsList,
    GithubOp::RulesetsGet,
    GithubOp::BranchProtectionGet,
    GithubOp::ActionsJobLogs,
    GithubOp::ActionsArtifactFileGet,
    GithubOp::ActionsArtifactExtract,
    GithubOp::IssuesSubIssuesList,
    GithubOp::IssuesSubIssuesAdd,
    GithubOp::IssuesSubIssuesRemove,
    GithubOp::ActionsRunsRerunFailed,
    GithubOp::IssuesSearch,
    GithubOp::PullsSearch,
    GithubOp::ProjectsItemsList,
    GithubOp::ProjectsItemFieldSet,
    GithubOp::IssuesCommentEdit,
    GithubOp::IssuesCommentDelete,
    GithubOp::IssuesCommentsList,
];

/// Which authority an operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GithubAccess {
    /// Read-only operation, authorised by `CODING_SOURCE_REPOS`.
    Read,
    /// Ordinary write, authorised by `CODING_OUTPUT_REPOS`.
    Write,
    /// Elevated write (merge and workflow control).
    Admin,
}

impl GithubOp {
    /// The stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IssuesCreate => "issues_create",
            Self::IssuesGet => "issues_get",
            Self::IssuesList => "issues_list",
            Self::IssuesUpdate => "issues_update",
            Self::IssuesComment => "issues_comment",
            Self::IssuesClose => "issues_close",
            Self::IssuesLabelsAdd => "issues_labels_add",
            Self::IssuesLabelsRemove => "issues_labels_remove",
            Self::IssuesAssigneesAdd => "issues_assignees_add",
            Self::IssuesAssigneesRemove => "issues_assignees_remove",
            Self::IssuesMilestonesList => "issues_milestones_list",
            Self::IssuesMilestonesCreate => "issues_milestones_create",
            Self::BranchesList => "branches_list",
            Self::BranchesGet => "branches_get",
            Self::BranchesCreate => "branches_create",
            Self::BranchesClaim => "branches_claim",
            Self::BranchesDelete => "branches_delete",
            Self::CommitsGet => "commits_get",
            Self::CommitsFiles => "commits_files",
            Self::CommitsCompare => "commits_compare",
            Self::CommitsCreateFileChanges => "commits_create_file_changes",
            Self::PullsCreate => "pulls_create",
            Self::PullsGet => "pulls_get",
            Self::PullsFiles => "pulls_files",
            Self::PullsList => "pulls_list",
            Self::PullsListFiles => "pulls_list_files",
            Self::PullsCommitsList => "pulls_commits_list",
            Self::PullsUpdate => "pulls_update",
            Self::PullsReview => "pulls_review",
            Self::PullsComment => "pulls_comment",
            Self::PullsChecks => "pulls_checks",
            Self::PullsMerge => "pulls_merge",
            Self::ActionsRunsList => "actions_runs_list",
            Self::ActionsRunsGet => "actions_runs_get",
            Self::ActionsRunsLogs => "actions_runs_logs",
            Self::ActionsRunsRerun => "actions_runs_rerun",
            Self::ActionsRunsCancel => "actions_runs_cancel",
            Self::WorkflowsList => "workflows_list",
            Self::WorkflowsDispatch => "workflows_dispatch",
            Self::WorkflowsEnable => "workflows_enable",
            Self::WorkflowsDisable => "workflows_disable",
            Self::ReposGet => "repos_get",
            Self::ReposList => "repos_list",
            Self::RepoTree => "repo_tree",
            Self::RepoContents => "repo_contents",
            Self::CodeSearch => "code_search",
            Self::CommitsChecks => "commits_checks",
            Self::PullsMarkReady => "pulls_mark_ready",
            Self::PullsReviewsList => "pulls_reviews_list",
            Self::PullsReviewCommentsList => "pulls_review_comments_list",
            Self::PullsReviewThreadsList => "pulls_review_threads_list",
            Self::PullsReviewThreadReply => "pulls_review_thread_reply",
            Self::PullsReviewThreadResolve => "pulls_review_thread_resolve",
            Self::PullsReviewThreadUnresolve => "pulls_review_thread_unresolve",
            Self::PullsReviewersRequest => "pulls_reviewers_request",
            Self::PullsAssigneesAdd => "pulls_assignees_add",
            Self::PullsAssigneesRemove => "pulls_assignees_remove",
            Self::PullsLabelsAdd => "pulls_labels_add",
            Self::PullsLabelsRemove => "pulls_labels_remove",
            Self::PullsConvertDraft => "pulls_convert_draft",
            Self::PullsAutoMergeEnable => "pulls_auto_merge_enable",
            Self::PullsAutoMergeDisable => "pulls_auto_merge_disable",
            Self::PullsMergeQueueEnqueue => "pulls_merge_queue_enqueue",
            Self::PullsMergeQueueDequeue => "pulls_merge_queue_dequeue",
            Self::PullsMergeState => "pulls_merge_state",
            Self::PullsUpdateBranch => "pulls_update_branch",
            Self::PullsClose => "pulls_close",
            Self::PullsReopen => "pulls_reopen",
            Self::IssuesReopen => "issues_reopen",
            Self::ChecksAnnotationsList => "checks_annotations_list",
            Self::ActionsRunsJobsGet => "actions_runs_jobs_get",
            Self::ActionsArtifactsList => "actions_artifacts_list",
            Self::ActionsArtifactDownload => "actions_artifact_download",
            Self::TagsList => "tags_list",
            Self::TagsCreate => "tags_create",
            Self::ReleasesList => "releases_list",
            Self::ReleasesCreate => "releases_create",
            Self::RulesetsList => "rulesets_list",
            Self::RulesetsGet => "rulesets_get",
            Self::BranchProtectionGet => "branch_protection_get",
            Self::ActionsJobLogs => "actions_job_logs",
            Self::ActionsArtifactFileGet => "actions_artifact_file_get",
            Self::ActionsArtifactExtract => "actions_artifact_extract",
            Self::IssuesSubIssuesList => "issues_sub_issues_list",
            Self::IssuesSubIssuesAdd => "issues_sub_issues_add",
            Self::IssuesSubIssuesRemove => "issues_sub_issues_remove",
            Self::ActionsRunsRerunFailed => "actions_runs_rerun_failed",
            Self::IssuesSearch => "issues_search",
            Self::PullsSearch => "pulls_search",
            Self::ProjectsItemsList => "projects_items_list",
            Self::ProjectsItemFieldSet => "projects_item_field_set",
            Self::IssuesCommentEdit => "issues_comment_edit",
            Self::IssuesCommentDelete => "issues_comment_delete",
            Self::IssuesCommentsList => "issues_comments_list",
        }
    }

    /// Parse the wire spelling; `None` for anything outside the closed set.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        ALL_OPS.iter().copied().find(|op| op.as_str() == value)
    }

    /// The authority this operation requires.
    #[must_use]
    pub fn access(self) -> GithubAccess {
        match self {
            Self::IssuesGet
            | Self::IssuesList
            | Self::IssuesMilestonesList
            | Self::BranchesList
            | Self::BranchesGet
            | Self::CommitsGet
            | Self::CommitsFiles
            | Self::CommitsCompare
            | Self::PullsGet
            | Self::PullsFiles
            | Self::PullsList
            | Self::PullsListFiles
            | Self::PullsCommitsList
            | Self::PullsChecks
            | Self::ActionsRunsList
            | Self::ActionsRunsGet
            | Self::ActionsRunsLogs
            | Self::WorkflowsList
            | Self::ReposGet
            | Self::ReposList
            | Self::RepoTree
            | Self::RepoContents
            | Self::CodeSearch
            | Self::CommitsChecks
            | Self::PullsReviewsList
            | Self::PullsReviewCommentsList
            | Self::PullsReviewThreadsList
            | Self::PullsMergeState
            | Self::ChecksAnnotationsList
            | Self::ActionsRunsJobsGet
            | Self::ActionsArtifactsList
            | Self::ActionsArtifactDownload
            | Self::TagsList
            | Self::ReleasesList
            | Self::RulesetsList
            | Self::RulesetsGet
            | Self::BranchProtectionGet
            | Self::IssuesCommentsList
            | Self::ProjectsItemsList
            | Self::PullsSearch
            | Self::IssuesSearch
            | Self::IssuesSubIssuesList
            | Self::ActionsArtifactExtract
            | Self::ActionsArtifactFileGet
            | Self::ActionsJobLogs => GithubAccess::Read,
            Self::PullsMerge
            | Self::ActionsRunsRerun
            | Self::ActionsRunsCancel
            | Self::WorkflowsDispatch
            | Self::WorkflowsEnable
            | Self::WorkflowsDisable
            | Self::PullsAutoMergeEnable
            | Self::PullsAutoMergeDisable
            | Self::PullsMergeQueueEnqueue
            | Self::PullsMergeQueueDequeue
            | Self::ActionsRunsRerunFailed => GithubAccess::Admin,
            _ => GithubAccess::Write,
        }
    }

    /// Whether the operation mutates GitHub state (ordinary or elevated write).
    #[must_use]
    pub fn is_write(self) -> bool {
        self.access() != GithubAccess::Read
    }
}

/// The single closed issue/PR/milestone state filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GithubState {
    /// Open items.
    Open,
    /// Closed items.
    Closed,
    /// Every state (list operations only).
    All,
}

impl GithubState {
    /// The GitHub wire spelling.
    #[must_use]
    pub fn as_github(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::All => "all",
        }
    }
}

/// The review action a `pulls_review` request submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewEvent {
    /// Approve the pull request.
    Approve,
    /// Request changes.
    RequestChanges,
    /// Leave a review comment without approving or blocking.
    Comment,
}

impl ReviewEvent {
    /// The GitHub review event spelling.
    #[must_use]
    pub fn as_github(self) -> &'static str {
        match self {
            Self::Approve => "APPROVE",
            Self::RequestChanges => "REQUEST_CHANGES",
            Self::Comment => "COMMENT",
        }
    }
}

/// How a merged pull request lands on the base branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    /// Create a merge commit.
    Merge,
    /// Squash into one commit.
    Squash,
    /// Rebase and merge.
    Rebase,
}

impl MergeMethod {
    /// The GitHub merge method spelling.
    #[must_use]
    pub fn as_github(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }

    /// The GitHub GraphQL `PullRequestMergeMethod` enum spelling.
    #[must_use]
    pub fn as_graphql(self) -> &'static str {
        match self {
            Self::Merge => "MERGE",
            Self::Squash => "SQUASH",
            Self::Rebase => "REBASE",
        }
    }
}

/// Encoding of one file change's `content` field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileEncoding {
    /// UTF-8 text (the default).
    #[default]
    Utf8,
    /// Base64-encoded bytes.
    Base64,
}

impl FileEncoding {
    /// The GitHub blob encoding spelling.
    #[must_use]
    pub fn as_github(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Base64 => "base64",
        }
    }
}

/// One file change in a `commits_create_file_changes` batch.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FileChange {
    /// Repository-relative path of the file.
    pub path: String,
    /// File content (empty for a deletion or an empty file).
    #[serde(default)]
    pub content: String,
    /// How `content` is encoded.
    #[serde(default)]
    pub encoding: FileEncoding,
    /// Delete the path instead of writing it.
    #[serde(default)]
    pub delete: bool,
}

/// The typed body of `POST /api/github`. Unknown fields are rejected.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GithubRequest {
    /// Which operation to run.
    pub op: GithubOp,
    /// Target repository, `owner/name` on github.com. Empty only for `repos_list`, which
    /// addresses an organisation through `owner`.
    #[serde(default)]
    pub repo: String,
    /// GitHub organisation for `repos_list` (its repositories are filtered to the source
    /// allowlist; other operations take their owner from `repo`).
    #[serde(default)]
    pub owner: Option<String>,
    /// Issue number for issue operations.
    #[serde(default)]
    pub issue_number: Option<u32>,
    /// Pull request number for pull request operations.
    #[serde(default)]
    pub pull_number: Option<u32>,
    /// Milestone number for assignment or list filtering.
    #[serde(default)]
    pub milestone_number: Option<u32>,
    /// Actions workflow run id.
    #[serde(default)]
    pub run_id: Option<u64>,
    /// Actions workflow id or filename.
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Title for an issue, pull request or milestone.
    #[serde(default)]
    pub title: Option<String>,
    /// Body text for an issue, pull request, comment, review or closing comment.
    #[serde(default)]
    pub body: Option<String>,
    /// Milestone description.
    #[serde(default)]
    pub description: Option<String>,
    /// Milestone due date (ISO-8601).
    #[serde(default)]
    pub due_on: Option<String>,
    /// Commit message for `commits_create_file_changes`; optional marker commit message for
    /// `branches_claim`, which appends the `Signed-off-by` trailer itself.
    #[serde(default)]
    pub message: Option<String>,
    /// Merge commit title.
    #[serde(default)]
    pub commit_title: Option<String>,
    /// Merge commit message.
    #[serde(default)]
    pub commit_message: Option<String>,
    /// State filter or new state.
    #[serde(default)]
    pub state: Option<GithubState>,
    /// Label names to attach, set or remove.
    #[serde(default)]
    pub labels: Option<Vec<String>>,
    /// Assignee logins to attach, set or remove.
    #[serde(default)]
    pub assignees: Option<Vec<String>>,
    /// Single assignee filter for `issues_list`.
    #[serde(default)]
    pub assignee: Option<String>,
    /// Clear the issue milestone (`milestone: null`).
    #[serde(default)]
    pub clear_milestone: Option<bool>,
    /// Branch name for branch and commit operations.
    #[serde(default)]
    pub branch: Option<String>,
    /// Base ref for pull requests, compare and branch creation.
    #[serde(default)]
    pub base: Option<String>,
    /// Head ref for pull requests and compare.
    #[serde(default)]
    pub head: Option<String>,
    /// Commit sha or ref.
    #[serde(default)]
    pub sha: Option<String>,
    /// Repository-relative path for `repo_contents` (empty/omitted is the repository root), or a
    /// file inside the artifact for `actions_artifact_file_get` and `actions_artifact_extract`.
    #[serde(default)]
    pub path: Option<String>,
    /// Text query for `code_search`, `issues_search` and `pulls_search`.
    #[serde(default)]
    pub query: Option<String>,
    /// Ref for workflow dispatch.
    #[serde(default, rename = "ref")]
    pub git_ref: Option<String>,
    /// Commit sha filter for `actions_runs_list`.
    #[serde(default)]
    pub head_sha: Option<String>,
    /// One-based page number.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size (1..=100).
    #[serde(default)]
    pub per_page: Option<u32>,
    /// Actions run status filter.
    #[serde(default)]
    pub status: Option<String>,
    /// Actions run event filter.
    #[serde(default)]
    pub event: Option<String>,
    /// Open a draft pull request.
    #[serde(default)]
    pub draft: Option<bool>,
    /// Review action for `pulls_review`.
    #[serde(default)]
    pub review_event: Option<ReviewEvent>,
    /// Merge method for `pulls_merge`.
    #[serde(default)]
    pub merge_method: Option<MergeMethod>,
    /// Minimum successful check count for `pulls_checks`.
    #[serde(default)]
    pub expected_checks: Option<u32>,
    /// Check names that must each have a successful latest run for `pulls_checks`.
    #[serde(default)]
    pub required_checks: Option<Vec<String>>,
    /// File changes for `commits_create_file_changes`.
    #[serde(default)]
    pub changes: Option<Vec<FileChange>>,
    /// Workflow dispatch inputs.
    #[serde(default)]
    pub inputs: Option<BTreeMap<String, String>>,
    /// Enable debug logging on a workflow rerun.
    #[serde(default)]
    pub enable_debug_logging: Option<bool>,
    /// Reviewer logins to request (or re-request) on a pull request.
    #[serde(default)]
    pub reviewers: Option<Vec<String>>,
    /// Review comment id for `pulls_review_thread_reply`, or conversation comment id for
    /// `issues_comment_edit` and `issues_comment_delete`.
    #[serde(default)]
    pub comment_id: Option<u64>,
    /// Review thread node id for review thread operations.
    #[serde(default)]
    pub thread_id: Option<String>,
    /// Check run id for `checks_annotations_list`.
    #[serde(default)]
    pub check_run_id: Option<u64>,
    /// Workflow artifact id for the artifact operations.
    #[serde(default)]
    pub artifact_id: Option<u64>,
    /// Ruleset id for `rulesets_get`.
    #[serde(default)]
    pub ruleset_id: Option<u64>,
    /// Tag name for tag and release creation.
    #[serde(default)]
    pub tag: Option<String>,
    /// Mark a release as prerelease.
    #[serde(default)]
    pub prerelease: Option<bool>,
    /// Branch or commit SHA a release tag targets.
    #[serde(default)]
    pub target_commitish: Option<String>,
    /// Expected head sha (40 hex characters): the head `pulls_update_branch` must still name, or
    /// the branch head `commits_create_file_changes` must still be before it writes.
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    /// Byte cap for `actions_artifact_download` and `actions_artifact_file_get` (1..=1048576), and
    /// `actions_job_logs` (1..=524288).
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// Actions job id for `actions_job_logs` (from `actions_runs_jobs_get`).
    #[serde(default)]
    pub job_id: Option<u64>,
    /// Newest log lines to return from `actions_job_logs` (1..=2000, default 200).
    #[serde(default)]
    pub tail_lines: Option<u32>,
    /// Text (or regular expression with `regex`) a log line must contain.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Treat `pattern` as a regular expression instead of literal text.
    #[serde(default)]
    pub regex: Option<bool>,
    /// Match `pattern` without regard to case.
    #[serde(default)]
    pub ignore_case: Option<bool>,
    /// Lines kept before and after each `pattern` match (0..=20).
    #[serde(default)]
    pub context_lines: Option<u32>,
    /// First byte to return from `actions_artifact_download` or `actions_artifact_file_get`.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Workspace that receives the file of `actions_artifact_extract`.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Workspace path for `actions_artifact_extract`; defaults to `path`.
    #[serde(default)]
    pub workspace_path: Option<String>,
    /// Workspace revision `actions_artifact_extract` must still find.
    #[serde(default)]
    pub expected_revision: Option<i64>,
    /// Child issue for `issues_sub_issues_add` and `issues_sub_issues_remove`, in the same repo.
    #[serde(default)]
    pub sub_issue_number: Option<u32>,
    /// Projects v2 number, of a project owned by the owner of `repo`.
    #[serde(default)]
    pub project_number: Option<u32>,
    /// Project field name: the filter of `projects_items_list`, the field of `projects_item_field_set`.
    #[serde(default)]
    pub project_field: Option<String>,
    /// Value of `project_field`.
    #[serde(default)]
    pub project_value: Option<String>,
    /// `next_cursor` of the previous `projects_items_list` page.
    #[serde(default)]
    pub cursor: Option<String>,
}

impl GithubRequest {
    /// Validate the repository shape, every bounded field and the per-operation required fields.
    ///
    /// # Errors
    ///
    /// `AppError::BadRequest` (code `invalid_request`) naming the first violated rule.
    #[allow(clippy::too_many_lines)] // reason: one linear field list followed by one op contract table.
    pub fn validate(&self) -> Result<(), AppError> {
        if self.op == GithubOp::ReposList {
            let owner = self
                .owner
                .as_deref()
                .ok_or_else(|| bad("repos_list requires owner".to_owned()))?;
            validate_login("owner", owner)?;
            if !self.repo.is_empty() {
                return Err(bad("repos_list takes owner, not repo".to_owned()));
            }
        } else {
            validate_repo(&self.repo)?;
        }
        for (field, value) in [
            ("issue_number", self.issue_number),
            ("pull_number", self.pull_number),
            ("milestone_number", self.milestone_number),
        ] {
            if value == Some(0) {
                return Err(bad(format!("{field} must be >= 1")));
            }
        }
        if self.run_id == Some(0) {
            return Err(bad("run_id must be >= 1".to_owned()));
        }
        for (field, value) in [
            ("job_id", self.job_id),
            ("comment_id", self.comment_id),
            ("check_run_id", self.check_run_id),
            ("artifact_id", self.artifact_id),
            ("ruleset_id", self.ruleset_id),
        ] {
            if value == Some(0) {
                return Err(bad(format!("{field} must be >= 1")));
            }
        }
        if let Some(max_bytes) = self.max_bytes {
            let cap = u32::try_from(MAX_ARTIFACT_DOWNLOAD_BYTES).unwrap_or(u32::MAX);
            if max_bytes == 0 || max_bytes > cap {
                return Err(bad(format!(
                    "max_bytes must be 1..={MAX_ARTIFACT_DOWNLOAD_BYTES}"
                )));
            }
        }
        if let Some(expected) = self.expected_checks
            && (expected == 0 || expected > MAX_EXPECTED_CHECKS)
        {
            return Err(bad(format!(
                "expected_checks must be 1..={MAX_EXPECTED_CHECKS}"
            )));
        }
        if let Some(page) = self.page
            && !(1..=MAX_PAGE).contains(&page)
        {
            return Err(bad(format!("page must be 1..={MAX_PAGE}")));
        }
        if let Some(per_page) = self.per_page
            && !(1..=MAX_PER_PAGE).contains(&per_page)
        {
            return Err(bad(format!("per_page must be 1..={MAX_PER_PAGE}")));
        }
        optional_text("title", self.title.as_deref(), MAX_TITLE_BYTES)?;
        optional_text("body", self.body.as_deref(), MAX_BODY_BYTES)?;
        optional_text(
            "description",
            self.description.as_deref(),
            MAX_DESCRIPTION_BYTES,
        )?;
        optional_text("message", self.message.as_deref(), MAX_COMMIT_MESSAGE_BYTES)?;
        optional_text(
            "commit_title",
            self.commit_title.as_deref(),
            MAX_TITLE_BYTES,
        )?;
        optional_text(
            "commit_message",
            self.commit_message.as_deref(),
            MAX_COMMIT_MESSAGE_BYTES,
        )?;
        if let Some(assignee) = &self.assignee {
            validate_login("assignee", assignee)?;
        }
        if let Some(status) = &self.status {
            validate_identifier("status", status)?;
        }
        if let Some(event) = &self.event {
            validate_identifier("event", event)?;
        }
        if let Some(due_on) = &self.due_on {
            validate_due_on(due_on)?;
        }
        if let Some(workflow_id) = &self.workflow_id {
            validate_workflow_id(workflow_id)?;
        }
        for (field, value, allow_colon) in [
            ("branch", self.branch.as_deref(), false),
            ("base", self.base.as_deref(), false),
            ("head", self.head.as_deref(), true),
            ("sha", self.sha.as_deref(), false),
            ("ref", self.git_ref.as_deref(), false),
        ] {
            if let Some(value) = value {
                validate_ref(field, value, allow_colon)?;
            }
        }
        if let Some(head_sha) = &self.head_sha {
            validate_hex("head_sha", head_sha)?;
        }
        if let Some(thread_id) = &self.thread_id {
            validate_thread_id(thread_id)?;
        }
        if let Some(tag) = &self.tag {
            validate_ref("tag", tag, false)?;
        }
        if let Some(target_commitish) = &self.target_commitish {
            validate_ref("target_commitish", target_commitish, false)?;
        }
        if let Some(expected_head_sha) = &self.expected_head_sha {
            validate_hex(FIELD_EXPECTED_HEAD_SHA, expected_head_sha)?;
        }
        if let Some(reviewers) = &self.reviewers {
            validate_reviewers(reviewers)?;
        }
        if let Some(labels) = &self.labels {
            validate_labels(labels)?;
        }
        if let Some(assignees) = &self.assignees {
            validate_assignees(assignees)?;
        }
        if let Some(required) = &self.required_checks {
            validate_required_checks(required)?;
        }
        if let Some(path) = &self.path {
            let trimmed = path.trim_matches('/');
            if trimmed.is_empty() {
                if path.len() > 2 || (path.len() == 1 && path != "/") {
                    return Err(bad("path is empty or malformed".to_owned()));
                }
            } else {
                validate_relative_path(path)?;
            }
        }
        if let Some(query) = &self.query {
            optional_text("query", Some(query), MAX_CODE_QUERY_BYTES)?;
            if query.chars().any(char::is_control) {
                return Err(bad("query must not contain control characters".to_owned()));
            }
        }
        if let Some(changes) = &self.changes {
            validate_changes(changes)?;
        }
        if let Some(inputs) = &self.inputs {
            validate_inputs(inputs)?;
        }

        match self.op {
            GithubOp::IssuesCreate => {
                required_text("title", self.title.as_deref(), MAX_TITLE_BYTES)?;
            }
            GithubOp::IssuesGet | GithubOp::IssuesReopen => {
                require_number("issue_number", self.issue_number)?;
            }
            GithubOp::IssuesList
            | GithubOp::IssuesMilestonesList
            | GithubOp::BranchesList
            | GithubOp::PullsList
            | GithubOp::ActionsRunsList
            | GithubOp::ActionsArtifactsList
            | GithubOp::WorkflowsList
            | GithubOp::ReposGet
            | GithubOp::ReposList
            | GithubOp::RepoContents
            | GithubOp::TagsList
            | GithubOp::ReleasesList
            | GithubOp::RulesetsList => {}
            GithubOp::IssuesUpdate => {
                require_number("issue_number", self.issue_number)?;
                reject_all_state(self.state)?;
                if self.clear_milestone == Some(true) && self.milestone_number.is_some() {
                    return Err(bad(
                        "clear_milestone and milestone_number are mutually exclusive".to_owned(),
                    ));
                }
                if self.title.is_none()
                    && self.body.is_none()
                    && self.state.is_none()
                    && self.labels.is_none()
                    && self.assignees.is_none()
                    && self.milestone_number.is_none()
                    && self.clear_milestone != Some(true)
                {
                    return Err(bad(
                        "issues_update requires at least one field to update".to_owned()
                    ));
                }
            }
            GithubOp::IssuesComment => {
                require_number("issue_number", self.issue_number)?;
                required_text("body", self.body.as_deref(), MAX_BODY_BYTES)?;
            }
            GithubOp::IssuesClose => {
                require_number("issue_number", self.issue_number)?;
                if let Some(comment) = self.body.as_deref() {
                    required_text("body", Some(comment), MAX_BODY_BYTES)?;
                }
            }
            GithubOp::IssuesLabelsAdd | GithubOp::IssuesLabelsRemove => {
                require_number("issue_number", self.issue_number)?;
                require_non_empty_list("labels", self.labels.as_deref())?;
            }
            GithubOp::IssuesAssigneesAdd | GithubOp::IssuesAssigneesRemove => {
                require_number("issue_number", self.issue_number)?;
                require_non_empty_list("assignees", self.assignees.as_deref())?;
            }
            GithubOp::IssuesMilestonesCreate => {
                required_text("title", self.title.as_deref(), MAX_TITLE_BYTES)?;
                reject_all_state(self.state)?;
            }
            GithubOp::BranchesGet | GithubOp::BranchesDelete | GithubOp::BranchProtectionGet => {
                required_text("branch", self.branch.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::BranchesClaim => {
                required_text("branch", self.branch.as_deref(), MAX_REF_BYTES)?;
                if let Some(message) = self.message.as_deref() {
                    required_text("message", Some(message), MAX_COMMIT_MESSAGE_BYTES)?;
                    if message
                        .chars()
                        .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
                    {
                        return Err(bad(
                            "message must not contain control characters other than newline and tab"
                                .to_owned(),
                        ));
                    }
                }
            }
            GithubOp::BranchesCreate => {
                required_text("branch", self.branch.as_deref(), MAX_REF_BYTES)?;
                if self.sha.is_some() && self.base.is_some() {
                    return Err(bad("branches_create takes sha or base, not both".to_owned()));
                }
            }
            GithubOp::CommitsGet | GithubOp::CommitsFiles | GithubOp::CommitsChecks => {
                required_text("sha", self.sha.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::CommitsCompare => {
                required_text("base", self.base.as_deref(), MAX_REF_BYTES)?;
                required_text("head", self.head.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::CommitsCreateFileChanges => {
                required_text("branch", self.branch.as_deref(), MAX_REF_BYTES)?;
                required_text("message", self.message.as_deref(), MAX_COMMIT_MESSAGE_BYTES)?;
                if self.changes.is_none() {
                    return Err(bad(
                        "changes is required for commits_create_file_changes".to_owned()
                    ));
                }
                if let Some(expected) = self.expected_head_sha.as_deref() {
                    validate_full_sha(FIELD_EXPECTED_HEAD_SHA, expected)?;
                }
            }
            GithubOp::PullsCreate => {
                required_text("title", self.title.as_deref(), MAX_TITLE_BYTES)?;
                required_text("head", self.head.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::PullsGet
            | GithubOp::PullsFiles
            | GithubOp::PullsListFiles
            | GithubOp::PullsCommitsList
            | GithubOp::PullsChecks
            | GithubOp::PullsMerge
            | GithubOp::PullsMarkReady
            | GithubOp::PullsReviewsList
            | GithubOp::PullsReviewCommentsList
            | GithubOp::PullsReviewThreadsList
            | GithubOp::PullsConvertDraft
            | GithubOp::PullsAutoMergeEnable
            | GithubOp::PullsAutoMergeDisable
            | GithubOp::PullsMergeQueueEnqueue
            | GithubOp::PullsMergeQueueDequeue
            | GithubOp::PullsMergeState
            | GithubOp::PullsUpdateBranch
            | GithubOp::PullsClose
            | GithubOp::PullsReopen => {
                require_number("pull_number", self.pull_number)?;
            }
            GithubOp::PullsReviewersRequest => {
                require_number("pull_number", self.pull_number)?;
                require_non_empty_list("reviewers", self.reviewers.as_deref())?;
            }
            GithubOp::PullsAssigneesAdd | GithubOp::PullsAssigneesRemove => {
                require_number("pull_number", self.pull_number)?;
                require_non_empty_list("assignees", self.assignees.as_deref())?;
            }
            GithubOp::PullsLabelsAdd | GithubOp::PullsLabelsRemove => {
                require_number("pull_number", self.pull_number)?;
                require_non_empty_list("labels", self.labels.as_deref())?;
            }
            GithubOp::PullsReviewThreadReply => {
                require_number("pull_number", self.pull_number)?;
                required_text("body", self.body.as_deref(), MAX_BODY_BYTES)?;
                if self.comment_id.is_some() == self.thread_id.is_some() {
                    return Err(bad(
                        "pulls_review_thread_reply takes exactly one of comment_id or thread_id"
                            .to_owned(),
                    ));
                }
            }
            GithubOp::PullsReviewThreadResolve | GithubOp::PullsReviewThreadUnresolve => {
                require_number("pull_number", self.pull_number)?;
                required_text("thread_id", self.thread_id.as_deref(), MAX_THREAD_ID_BYTES)?;
            }
            GithubOp::PullsUpdate => {
                require_number("pull_number", self.pull_number)?;
                reject_all_state(self.state)?;
                if self.title.is_none()
                    && self.body.is_none()
                    && self.state.is_none()
                    && self.base.is_none()
                {
                    return Err(bad(
                        "pulls_update requires at least one of title, body, state or base"
                            .to_owned(),
                    ));
                }
            }
            GithubOp::PullsReview => {
                require_number("pull_number", self.pull_number)?;
                let Some(event) = self.review_event else {
                    return Err(bad("review_event is required for pulls_review".to_owned()));
                };
                if event != ReviewEvent::Approve {
                    required_text("body", self.body.as_deref(), MAX_BODY_BYTES)?;
                }
            }
            GithubOp::PullsComment => {
                require_number("pull_number", self.pull_number)?;
                required_text("body", self.body.as_deref(), MAX_BODY_BYTES)?;
            }
            GithubOp::ActionsRunsGet
            | GithubOp::ActionsRunsLogs
            | GithubOp::ActionsRunsRerun
            | GithubOp::ActionsRunsRerunFailed
            | GithubOp::ActionsRunsCancel
            | GithubOp::ActionsRunsJobsGet => {
                if self.run_id.is_none_or(|run_id| run_id == 0) {
                    return Err(bad("run_id is required and must be >= 1".to_owned()));
                }
            }
            GithubOp::IssuesSubIssuesList
            | GithubOp::IssuesSubIssuesAdd
            | GithubOp::IssuesSubIssuesRemove => sub_issues::validate(self)?,
            GithubOp::CodeSearch | GithubOp::IssuesSearch | GithubOp::PullsSearch => {
                search::validate(self)?;
            }
            GithubOp::ProjectsItemsList => projects::validate_list(self)?,
            GithubOp::ProjectsItemFieldSet => projects::validate_set(self)?,
            GithubOp::IssuesCommentsList => {
                need(self.issue_number, "issue_number")?;
            }
            GithubOp::IssuesCommentEdit | GithubOp::IssuesCommentDelete => {
                comments::validate(self)?;
            }
            GithubOp::ActionsJobLogs => job_log::validate(self)?,
            GithubOp::ChecksAnnotationsList => {
                if self.check_run_id.is_some() == self.sha.is_some() {
                    return Err(bad(
                        "checks_annotations_list takes exactly one of check_run_id or sha"
                            .to_owned(),
                    ));
                }
            }
            GithubOp::ActionsArtifactDownload | GithubOp::ActionsArtifactFileGet => {
                artifact::validate(self)?;
            }
            GithubOp::ActionsArtifactExtract => artifact::validate_extract(self)?,
            GithubOp::TagsCreate => {
                required_text("tag", self.tag.as_deref(), MAX_REF_BYTES)?;
                required_text("sha", self.sha.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::ReleasesCreate => {
                required_text("tag", self.tag.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::RulesetsGet => match self.ruleset_id {
                Some(0) | None => {
                    return Err(bad("ruleset_id is required and must be >= 1".to_owned()));
                }
                Some(_) => {}
            },
            GithubOp::WorkflowsDispatch => {
                required_text(
                    "workflow_id",
                    self.workflow_id.as_deref(),
                    MAX_WORKFLOW_ID_BYTES,
                )?;
                required_text("ref", self.git_ref.as_deref(), MAX_REF_BYTES)?;
            }
            GithubOp::WorkflowsEnable | GithubOp::WorkflowsDisable => {
                required_text(
                    "workflow_id",
                    self.workflow_id.as_deref(),
                    MAX_WORKFLOW_ID_BYTES,
                )?;
            }
            GithubOp::RepoTree => {
                if self.sha.is_none() && self.git_ref.is_none() {
                    return Err(bad("repo_tree requires sha or ref".to_owned()));
                }
                if self.sha.is_some() && self.git_ref.is_some() {
                    return Err(bad("repo_tree takes sha or ref, not both".to_owned()));
                }
            }
        }
        Ok(())
    }
}

/// The repository allowlists the gateway consults.
#[derive(Debug, Clone, Copy)]
pub struct GithubAllowlists<'a> {
    /// `CODING_SOURCE_REPOS`: repositories that may be read.
    pub source: &'a [String],
    /// `CODING_OUTPUT_REPOS`: repositories ordinary writes may target.
    pub output: &'a [String],
    /// `CODING_GITHUB_ADMIN_REPOS`: repositories elevated writes (merge/workflow) may target.
    /// `None` means unset (elevated writes inherit `output`); `Some([])` explicitly denies every
    /// elevated write.
    pub admin: Option<&'a [String]>,
}

/// Authorize `op` on `repo` against the allowlists, before any GitHub call.
///
/// # Errors
///
/// `AppError::Coded` with status 403 and code `github_permission_denied` when the repository is
/// not on the required allowlist.
pub fn authorize(repo: &str, op: GithubOp, lists: &GithubAllowlists<'_>) -> Result<(), AppError> {
    let (allowlist, env_name) = match op.access() {
        GithubAccess::Read => (lists.source, SOURCE_REPOS_ENV),
        GithubAccess::Write => (lists.output, OUTPUT_REPOS_ENV),
        GithubAccess::Admin => match lists.admin {
            Some(admin) => (admin, GITHUB_ADMIN_REPOS_ENV),
            None => (lists.output, OUTPUT_REPOS_ENV),
        },
    };
    if repo_allowed(allowlist, repo) {
        Ok(())
    } else {
        Err(permission_denied(format!(
            "{repo} is not on {env_name}; this operation is refused before any GitHub call"
        )))
    }
}

/// Authorize listing an organisation's repositories against `CODING_SOURCE_REPOS`.
///
/// The owner must have at least one allowlist entry: `owner/*`, an exact `owner/name`, or the
/// global wildcard `*` / `*/*` (same semantics as [`repo_allowed`]: any repository the GitHub
/// credential can access). Individual results are filtered through [`repo_allowed`] before they
/// are returned, so a listing never exposes a repository outside the allowlist.
///
/// # Errors
///
/// `AppError::Coded` with status 403 and code `github_permission_denied` when the owner has no
/// source allowlist entry.
pub fn authorize_owner(owner: &str, lists: &GithubAllowlists<'_>) -> Result<(), AppError> {
    let allowed = lists.source.iter().any(|entry| {
        let entry = entry.trim();
        if entry == "*" || entry == "*/*" {
            return true;
        }
        if let Some(org) = entry.strip_suffix("/*") {
            org.eq_ignore_ascii_case(owner)
        } else {
            entry
                .split_once('/')
                .is_some_and(|(org, name)| !name.is_empty() && org.eq_ignore_ascii_case(owner))
        }
    });
    if allowed {
        Ok(())
    } else {
        Err(permission_denied(format!(
            "organisation {owner} has no entry on {SOURCE_REPOS_ENV}; repository listing is refused before any GitHub call"
        )))
    }
}

/// Whether `branch` is a protected target: the repository default branch, `main` or `master`
/// (normalised across `refs/heads/`, `heads/`, a leading slash and case). A name that is not a valid
/// ref counts as protected, because a URL could turn it into one.
#[must_use]
pub fn is_protected_branch(branch: &str, default_branch: Option<&str>) -> bool {
    let normalized = normalize_branch(branch).to_ascii_lowercase();
    if crate::ref_name::problem(&normalized).is_some() {
        return true;
    }
    if normalized == "main" || normalized == "master" {
        return true;
    }
    default_branch.is_some_and(|default| {
        let default = normalize_branch(default).to_ascii_lowercase();
        !default.is_empty() && default == normalized
    })
}

/// Execute one gateway request against GitHub using the App installation token.
///
/// Validation and allowlist checks run before the token is minted or any GitHub request is sent.
/// Write operations fetch the repository metadata first and refuse a protected default-branch
/// target before any mutation. Repository visibility is not a write control: the allowlist and
/// the GitHub credential are the access boundary.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid request, `AppError::Coded` 403
/// `github_permission_denied` for an allowlist/default-branch refusal or a
/// GitHub 401/403, 404 `github_not_found`, `503 github_not_configured` without the App, and
/// `github_api_error` for other upstream failures (retryable on 5xx, 429 and transport errors).
pub async fn execute(
    github_app: Option<&GitHubApp>,
    lists: &GithubAllowlists<'_>,
    req: &GithubRequest,
) -> Result<Value, AppError> {
    let mut answer = dispatch(github_app, lists, req).await?;
    foreign_repos::hide(&mut answer, &req.repo, lists.source);
    Ok(answer)
}

#[allow(clippy::too_many_lines)] // reason: one linear request pipeline plus the closed op dispatch.
async fn dispatch(
    github_app: Option<&GitHubApp>,
    lists: &GithubAllowlists<'_>,
    req: &GithubRequest,
) -> Result<Value, AppError> {
    req.validate()?;
    if req.op == GithubOp::ReposList {
        let owner = req
            .owner
            .as_deref()
            .ok_or_else(|| bad("repos_list requires owner".to_owned()))?;
        authorize_owner(owner, lists)?;
    } else {
        authorize(&req.repo, req.op, lists)?;
    }
    let app = github_app.ok_or_else(|| {
        AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_not_configured",
            "the GitHub App is not configured, so no GitHub operation can run".to_owned(),
        )
    })?;
    let token_repo = if req.op == GithubOp::ReposList {
        format!("{}/_", req.owner.as_deref().unwrap_or_default())
    } else {
        req.repo.clone()
    };
    let (token, api_base) = app.token_and_api_for(&token_repo).await.map_err(|err| {
        AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("the GitHub App installation token could not be obtained: {err}"),
        )
    })?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(same_repository_redirects())
        .build()
        .map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("could not build the GitHub client: {err}"),
            )
        })?;
    let api = Api {
        client: &client,
        base: &api_base,
        token: &token,
    };

    let repo_meta = if req.op.is_write() {
        let path = format!("/repos/{}", req.repo);
        let meta = api.expect_ok(Method::GET, &path, None).await?;
        Some(meta)
    } else {
        None
    };

    if matches!(
        req.op,
        GithubOp::BranchesCreate
            | GithubOp::BranchesClaim
            | GithubOp::BranchesDelete
            | GithubOp::CommitsCreateFileChanges
    ) {
        let meta = repo_meta.as_ref().ok_or_else(|| {
            AppError::Unavailable("repository metadata is missing for a write".to_owned())
        })?;
        enforce_branch_write(req, meta)?;
    }

    match req.op {
        GithubOp::IssuesCreate
        | GithubOp::IssuesGet
        | GithubOp::IssuesList
        | GithubOp::IssuesUpdate
        | GithubOp::IssuesComment
        | GithubOp::IssuesClose
        | GithubOp::IssuesLabelsAdd
        | GithubOp::IssuesLabelsRemove
        | GithubOp::IssuesAssigneesAdd
        | GithubOp::IssuesAssigneesRemove
        | GithubOp::IssuesMilestonesList
        | GithubOp::IssuesMilestonesCreate
        | GithubOp::IssuesReopen => issues_group(&api, req)
            .await
            .map(|answer| sub_issues::without_foreign_links(answer, &req.repo)),
        GithubOp::BranchesList
        | GithubOp::BranchesGet
        | GithubOp::BranchesCreate
        | GithubOp::BranchesClaim
        | GithubOp::BranchesDelete => branches_group(&api, req, repo_meta.as_ref()).await,
        GithubOp::CommitsGet
        | GithubOp::CommitsFiles
        | GithubOp::CommitsCompare
        | GithubOp::CommitsCreateFileChanges
        | GithubOp::CommitsChecks => commits_group(&api, req).await,
        GithubOp::PullsCreate
        | GithubOp::PullsGet
        | GithubOp::PullsFiles
        | GithubOp::PullsList
        | GithubOp::PullsListFiles
        | GithubOp::PullsCommitsList
        | GithubOp::PullsUpdate
        | GithubOp::PullsReview
        | GithubOp::PullsComment
        | GithubOp::PullsChecks
        | GithubOp::PullsMerge
        | GithubOp::PullsMarkReady => pulls_group(&api, req, repo_meta.as_ref()).await,
        GithubOp::PullsReviewsList
        | GithubOp::PullsReviewCommentsList
        | GithubOp::PullsReviewThreadsList
        | GithubOp::PullsReviewThreadReply
        | GithubOp::PullsReviewThreadResolve
        | GithubOp::PullsReviewThreadUnresolve => review_threads_group(&api, req).await,
        GithubOp::PullsReviewersRequest
        | GithubOp::PullsAssigneesAdd
        | GithubOp::PullsAssigneesRemove
        | GithubOp::PullsLabelsAdd
        | GithubOp::PullsLabelsRemove
        | GithubOp::PullsConvertDraft
        | GithubOp::PullsAutoMergeEnable
        | GithubOp::PullsAutoMergeDisable
        | GithubOp::PullsMergeQueueEnqueue
        | GithubOp::PullsMergeQueueDequeue
        | GithubOp::PullsMergeState
        | GithubOp::PullsUpdateBranch
        | GithubOp::PullsClose
        | GithubOp::PullsReopen => pull_controls_group(&api, req).await,
        GithubOp::ActionsRunsList
        | GithubOp::ActionsRunsGet
        | GithubOp::ActionsRunsLogs
        | GithubOp::ActionsRunsRerun
        | GithubOp::ActionsRunsRerunFailed
        | GithubOp::ActionsRunsCancel => actions_group(&api, req).await,
        GithubOp::ActionsRunsJobsGet
        | GithubOp::ActionsArtifactsList
        | GithubOp::ChecksAnnotationsList => actions_details_group(&api, req).await,
        GithubOp::IssuesSubIssuesList => sub_issues::list(&api, req).await,
        GithubOp::IssuesSubIssuesAdd | GithubOp::IssuesSubIssuesRemove => {
            sub_issues::change(&api, req).await
        }
        GithubOp::CodeSearch => search::code(&api, req).await,
        GithubOp::IssuesSearch | GithubOp::PullsSearch => search::document(&api, req).await,
        GithubOp::ProjectsItemsList => projects::list(&api, req).await,
        GithubOp::ProjectsItemFieldSet => projects::set_field(&api, req).await,
        GithubOp::IssuesCommentsList => comments::list(&api, req).await,
        GithubOp::IssuesCommentEdit | GithubOp::IssuesCommentDelete => {
            comments::change(&api, req).await
        }
        GithubOp::ActionsJobLogs => job_log::document(&api, req).await,
        GithubOp::ActionsArtifactDownload => artifact::download(&api, req).await,
        GithubOp::ActionsArtifactFileGet => artifact::read_file(&api, req).await,
        GithubOp::ActionsArtifactExtract => artifact::extract_file(&api, req).await,
        GithubOp::WorkflowsList
        | GithubOp::WorkflowsDispatch
        | GithubOp::WorkflowsEnable
        | GithubOp::WorkflowsDisable => workflows_group(&api, req).await,
        GithubOp::ReposGet => repos_get_group(&api, req).await,
        GithubOp::ReposList => repos_list_group(&api, req, lists).await,
        GithubOp::RepoTree | GithubOp::RepoContents => repo_content_group(&api, req).await,
        GithubOp::TagsList
        | GithubOp::TagsCreate
        | GithubOp::ReleasesList
        | GithubOp::ReleasesCreate
        | GithubOp::RulesetsList
        | GithubOp::RulesetsGet
        | GithubOp::BranchProtectionGet => releases_rules_group(&api, req).await,
    }
}

/// `repo_tree` and `repo_contents`: bounded reads over one allowlisted repository.
#[allow(clippy::too_many_lines)] // reason: two flat read operations over the same API.
async fn repo_content_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::RepoTree => {
            let target = req
                .sha
                .as_deref()
                .or(req.git_ref.as_deref())
                .ok_or_else(|| bad("repo_tree requires sha or ref".to_owned()))?;
            let path = format!(
                "/repos/{repo}/git/trees/{}?recursive=1",
                encode_path(target)
            );
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let items = array_field(&body, "tree");
            let total = items.len();
            let mut entries = Vec::with_capacity(total.min(MAX_TREE_ENTRIES));
            for item in items.iter().take(MAX_TREE_ENTRIES) {
                entries.push(json!({
                    "path": item.get("path").cloned().unwrap_or(Value::Null),
                    "mode": item.get("mode").cloned().unwrap_or(Value::Null),
                    "type": item.get("type").cloned().unwrap_or(Value::Null),
                    "size": item.get("size").cloned().unwrap_or(Value::Null),
                    "sha": item.get("sha").cloned().unwrap_or(Value::Null),
                }));
            }
            let github_truncated = body
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(json!({
                "repo": repo,
                "target": target,
                "tree_sha": body.get("sha").cloned().unwrap_or(Value::Null),
                "entries": entries,
                "total_entries": total,
                "truncated": github_truncated || total > MAX_TREE_ENTRIES,
            }))
        }
        GithubOp::RepoContents => {
            let raw_path = req.path.as_deref().unwrap_or("").trim_matches('/');
            let path_suffix = if raw_path.is_empty() {
                String::new()
            } else {
                format!("/{}", encode_path(raw_path))
            };
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if let Some(git_ref) = req.git_ref.as_deref().or(req.sha.as_deref()) {
                pairs.push(("ref", git_ref.to_owned()));
            }
            let path = format!(
                "/repos/{repo}/contents{path_suffix}{}",
                query_string(&pairs)
            );
            let body = api.expect_ok(Method::GET, &path, None).await?;
            match body {
                Value::Array(items) => {
                    let total = items.len();
                    let entries: Vec<Value> = items
                        .iter()
                        .take(MAX_CONTENTS_ENTRIES)
                        .map(|item| {
                            json!({
                                "name": item.get("name").cloned().unwrap_or(Value::Null),
                                "path": item.get("path").cloned().unwrap_or(Value::Null),
                                "type": item.get("type").cloned().unwrap_or(Value::Null),
                                "size": item.get("size").cloned().unwrap_or(Value::Null),
                                "sha": item.get("sha").cloned().unwrap_or(Value::Null),
                            })
                        })
                        .collect();
                    Ok(json!({
                        "repo": repo,
                        "path": raw_path,
                        "kind": "directory",
                        "entries": entries,
                        "total_entries": total,
                        "truncated": total > MAX_CONTENTS_ENTRIES,
                    }))
                }
                Value::Object(object) => {
                    let size = object.get("size").and_then(Value::as_u64).unwrap_or(0);
                    let truncated =
                        size > u64::try_from(MAX_FILE_CONTENT_BYTES).unwrap_or(u64::MAX);
                    let content = if truncated {
                        Value::Null
                    } else {
                        object
                            .get("content")
                            .and_then(Value::as_str)
                            .map_or(Value::Null, |raw| {
                                Value::String(
                                    raw.chars()
                                        .filter(|ch| *ch != '\n' && *ch != '\r')
                                        .collect(),
                                )
                            })
                    };
                    Ok(json!({
                        "repo": repo,
                        "path": object.get("path").cloned().unwrap_or_else(|| json!(raw_path)),
                        "kind": "file",
                        "name": object.get("name").cloned().unwrap_or(Value::Null),
                        "sha": object.get("sha").cloned().unwrap_or(Value::Null),
                        "size": size,
                        "encoding": "base64",
                        "content": content,
                        "truncated": truncated,
                    }))
                }
                _ => Err(AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub returned an unexpected contents document".to_owned(),
                )),
            }
        }
        _ => Err(unexpected_op(req.op)),
    }
}

/// `repos_get`: read one allowlisted repository's metadata.
async fn repos_get_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    api.expect_ok(Method::GET, &format!("/repos/{}", req.repo), None)
        .await
}

/// `repos_list`: list one allowlisted organisation's repositories, filtered to the source
/// allowlist so the response never names a repository the caller could not read.
async fn repos_list_group(
    api: &Api<'_>,
    req: &GithubRequest,
    lists: &GithubAllowlists<'_>,
) -> Result<Value, AppError> {
    let owner = req
        .owner
        .as_deref()
        .ok_or_else(|| bad("repos_list requires owner".to_owned()))?;
    let mut pairs: Vec<(&str, String)> = Vec::new();
    push_paging(&mut pairs, req);
    let path = format!(
        "/orgs/{}/repos{}",
        encode_segment(owner),
        query_string(&pairs)
    );
    let value = api.expect_ok(Method::GET, &path, None).await?;
    let Some(items) = value.as_array() else {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub returned a non-list for repository discovery".to_owned(),
        ));
    };
    let filtered: Vec<Value> = items
        .iter()
        .filter(|item| {
            item.get("full_name")
                .and_then(Value::as_str)
                .is_some_and(|name| repo_allowed(lists.source, name))
        })
        .cloned()
        .collect();
    Ok(Value::Array(filtered))
}

// ─────────────────────────────────────────────────────────────────────────────
// GitHub HTTP plumbing
// ─────────────────────────────────────────────────────────────────────────────

struct ApiResponse {
    status: StatusCode,
    body: Value,
    rate_limited: bool,
}

struct Api<'a> {
    client: &'a reqwest::Client,
    base: &'a str,
    token: &'a str,
}

impl Api<'_> {
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<ApiResponse, AppError> {
        let url = format!("{}{path}", self.base);
        let mut request = self
            .client
            .request(method, url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("user-agent", "coding-github-gateway")
            .bearer_auth(self.token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("the GitHub request failed: {err}"),
            )
        })?;
        let status = response.status();
        let exhausted = status == StatusCode::FORBIDDEN
            && response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|value| value.to_str().ok())
                == Some("0");
        let retry_after =
            status == StatusCode::FORBIDDEN && response.headers().contains_key("retry-after");
        let text = response.text().await.unwrap_or_default();
        let body = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        let rate_limited = status == StatusCode::FORBIDDEN
            && (exhausted || retry_after || indicates_rate_limit(&body));
        Ok(ApiResponse {
            status,
            body,
            rate_limited,
        })
    }

    async fn expect_ok(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, AppError> {
        let response = self.call(method, path, body).await?;
        if response.status.is_success() {
            return Ok(response.body);
        }
        Err(map_failure(&response, path))
    }

    async fn graphql(&self, query: &str, variables: Value) -> Result<Value, AppError> {
        let response = self
            .call(
                Method::POST,
                "/graphql",
                Some(&json!({ "query": query, "variables": variables })),
            )
            .await?;
        if !response.status.is_success() {
            return Err(map_failure(&response, "/graphql"));
        }
        if let Some(errors) = response.body.get("errors").and_then(Value::as_array)
            && !errors.is_empty()
        {
            return Err(graphql_error(errors));
        }
        Ok(response.body)
    }

    /// Open a download: follow GitHub's redirect to the storage host and return the response once
    /// it is a success. `range` is a `Range` header value.
    async fn open_download(
        &self,
        path: &str,
        what: &str,
        range: Option<&str>,
    ) -> Result<reqwest::Response, AppError> {
        let url = format!("{}{path}", self.base);
        let mut request = self
            .client
            .get(url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("user-agent", "coding-github-gateway")
            .bearer_auth(self.token);
        if let Some(range) = range {
            request = request.header("range", range);
        }
        let response = request
            .send()
            .await
            .map_err(|err| download_failed(what, &err))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let exhausted = status == StatusCode::FORBIDDEN
            && response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|value| value.to_str().ok())
                == Some("0");
        let retry_after =
            status == StatusCode::FORBIDDEN && response.headers().contains_key("retry-after");
        let text = response.text().await.unwrap_or_default();
        let body = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        let rate_limited = status == StatusCode::FORBIDDEN
            && (exhausted || retry_after || indicates_rate_limit(&body));
        Err(map_failure(
            &ApiResponse {
                status,
                body,
                rate_limited,
            },
            path,
        ))
    }

    async fn download(&self, path: &str) -> Result<(Vec<u8>, String), AppError> {
        let what = "action log";
        let response = self.open_download(path, what, None).await?;
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if let Some(length) = response.content_length()
            && length > u64::try_from(MAX_LOG_BYTES).unwrap_or(u64::MAX)
        {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "github_api_error",
                format!("the action log is {length} bytes, over the {MAX_LOG_BYTES}-byte cap"),
            ));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|err| download_failed(what, &err))?;
        if bytes.len() > MAX_LOG_BYTES {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "github_api_error",
                format!(
                    "the action log is {} bytes, over the {MAX_LOG_BYTES}-byte cap",
                    bytes.len()
                ),
            ));
        }
        Ok((bytes.to_vec(), content_type))
    }
}

/// Follow redirects, except from an issue: GitHub redirects a transferred issue to its new
/// repository, which the caller's allowlist may not hold.
fn same_repository_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let from_issue = attempt
            .previous()
            .first()
            .is_some_and(|url| is_issue_path(url.path()));
        if from_issue {
            attempt.stop()
        } else {
            reqwest::redirect::Policy::limited(5).redirect(attempt)
        }
    })
}

/// Whether an API path is below `/repos/{owner}/{name}/issues/`.
fn is_issue_path(path: &str) -> bool {
    path.split_once("/repos/").is_some_and(|(_, rest)| {
        let mut parts = rest.split('/').skip(2);
        parts.next() == Some("issues") && parts.next().is_some()
    })
}

/// A transport failure while requesting or reading `what`.
fn download_failed(what: &str, err: &reqwest::Error) -> AppError {
    AppError::coded_retryable(
        StatusCode::BAD_GATEWAY,
        "github_api_error",
        // The redirect target is a pre-signed storage URL: never echo it.
        format!("the {what} could not be read: {}", without_url(err)),
    )
}

/// The error's kind without the request URL.
fn without_url(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "the request timed out"
    } else if err.is_connect() {
        "the connection failed"
    } else if err.is_redirect() {
        "too many redirects"
    } else {
        "the transfer failed"
    }
}

/// Whether a GitHub error body names a primary/secondary rate limit or abuse detection, even
/// when the response does not carry `x-ratelimit-remaining: 0` (GitHub's secondary limit).
pub(crate) fn indicates_rate_limit(body: &Value) -> bool {
    let mut texts: Vec<&str> = Vec::new();
    if let Some(message) = body.get("message").and_then(Value::as_str) {
        texts.push(message);
    }
    if let Some(text) = body.as_str() {
        texts.push(text);
    }
    if let Some(errors) = body.get("errors").and_then(Value::as_array) {
        for error in errors {
            if error.get("type").and_then(Value::as_str) == Some("RATE_LIMITED") {
                return true;
            }
            if let Some(message) = error.get("message").and_then(Value::as_str) {
                texts.push(message);
            }
        }
    }
    texts.iter().any(|text| {
        let lowered = text.to_ascii_lowercase();
        lowered.contains("rate limit") || lowered.contains("abuse detection")
    })
}

fn map_failure(response: &ApiResponse, path: &str) -> AppError {
    let snippet: String = response.body.to_string().chars().take(300).collect();
    match response.status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            if response.rate_limited {
                AppError::coded_retryable(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "github_api_error",
                    format!("GitHub rate limit exhausted for {path}: {snippet}"),
                )
            } else {
                permission_denied(format!(
                    "GitHub refused {path} with HTTP {}: {snippet}",
                    response.status.as_u16()
                ))
            }
        }
        StatusCode::NOT_FOUND => AppError::coded(
            StatusCode::NOT_FOUND,
            "github_not_found",
            format!("GitHub answered 404 for {path}: {snippet}"),
        ),
        // The answer names the new location, so it is not repeated.
        status if status.is_redirection() => AppError::coded(
            StatusCode::NOT_FOUND,
            "github_not_found",
            format!(
                "GitHub redirected {path}: the issue was transferred to another repository, or \
                 the repository was renamed"
            ),
        ),
        StatusCode::TOO_MANY_REQUESTS => AppError::coded_retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "github_api_error",
            format!("GitHub answered 429 for {path}: {snippet}"),
        ),
        status if status.is_server_error() => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("GitHub answered {status} for {path}: {snippet}"),
        ),
        status => AppError::coded(
            status,
            "github_api_error",
            format!("GitHub answered {status} for {path}: {snippet}"),
        ),
    }
}

fn graphql_error(errors: &[Value]) -> AppError {
    let first = errors.first();
    let kind = first
        .and_then(|error| error.get("type"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let message = first
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("unknown GraphQL error");
    let lowered = message.to_ascii_lowercase();
    let snippet: String = errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
        .chars()
        .take(300)
        .collect();
    if lowered.contains("auto-merge") || lowered.contains("auto merge") {
        return AppError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "github_auto_merge_unavailable",
            format!("GitHub refused the auto-merge operation: {snippet}"),
        );
    }
    if kind == "RATE_LIMITED"
        || lowered.contains("rate limit")
        || lowered.contains("abuse detection")
    {
        return AppError::coded_retryable(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_api_error",
            format!("GitHub GraphQL rate limit exceeded: {snippet}"),
        );
    }
    match kind {
        "NOT_FOUND" => AppError::coded(
            StatusCode::NOT_FOUND,
            "github_not_found",
            format!("GitHub GraphQL answered NOT_FOUND: {snippet}"),
        ),
        "FORBIDDEN" => {
            permission_denied(format!("GitHub GraphQL refused the operation: {snippet}"))
        }
        _ => AppError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "github_api_error",
            format!("GitHub GraphQL answered an error: {snippet}"),
        ),
    }
}

fn permission_denied(message: impl Into<String>) -> AppError {
    AppError::coded(StatusCode::FORBIDDEN, "github_permission_denied", message)
}

/// The branch head no longer names the sha the write was conditioned on.
fn head_moved_error(
    repo: &str,
    branch: &str,
    expected_head_sha: &str,
    head_sha: Option<&str>,
) -> AppError {
    let current = head_sha.unwrap_or("unknown");
    AppError::coded(
        StatusCode::CONFLICT,
        "head_moved",
        format!(
            "branch {branch:?} on {repo} moved: expected head {expected_head_sha}, current head \
             is {current}"
        ),
    )
    .with_details(json!({
        "repo": repo,
        "branch": branch,
        "expected_head_sha": expected_head_sha,
        "head_sha": head_sha,
    }))
}

/// Read the current head sha of `branch`, or `None` when the read fails or returns no sha.
async fn current_branch_head(api: &Api<'_>, repo: &str, branch: &str) -> Option<String> {
    let path = format!("/repos/{repo}/git/ref/heads/{}", encode_path(branch));
    let response = api.call(Method::GET, &path, None).await.ok()?;
    if !response.status.is_success() {
        return None;
    }
    response.body["object"]["sha"].as_str().map(str::to_owned)
}

fn bad(message: String) -> AppError {
    AppError::BadRequest(message)
}

fn need<T>(value: Option<T>, field: &str) -> Result<T, AppError> {
    value.ok_or_else(|| bad(format!("{field} is required for this op")))
}

fn unexpected_op(op: GithubOp) -> AppError {
    AppError::BadRequest(format!(
        "{} was routed to the wrong operation group",
        op.as_str()
    ))
}

fn default_branch_name(meta: &Value) -> Result<&str, AppError> {
    meta.get("default_branch")
        .and_then(Value::as_str)
        .filter(|branch| !branch.is_empty())
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "github_api_error",
                "GitHub returned no default_branch; refusing a branch write without it".to_owned(),
            )
        })
}

fn enforce_branch_write(req: &GithubRequest, meta: &Value) -> Result<(), AppError> {
    let default_branch = default_branch_name(meta)?;
    let branch = need(req.branch.as_deref(), "branch")?;
    if is_protected_branch(branch, Some(default_branch)) {
        return Err(permission_denied(format!(
            "refusing to write to protected/default branch {branch:?} on {} (default branch: \
             {default_branch})",
            req.repo
        )));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Operation groups
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_lines)] // reason: one flat table of issue operations over the same API.
async fn issues_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::IssuesCreate => {
            let title = need(req.title.as_deref(), "title")?;
            let mut body = Map::new();
            body.insert("title".to_owned(), json!(title));
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(labels) = &req.labels {
                body.insert("labels".to_owned(), json!(labels));
            }
            if let Some(assignees) = &req.assignees {
                body.insert("assignees".to_owned(), json!(assignees));
            }
            if let Some(milestone) = req.milestone_number {
                body.insert("milestone".to_owned(), json!(milestone));
            }
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::IssuesGet => {
            let number = need(req.issue_number, "issue_number")?;
            let issue = api
                .expect_ok(Method::GET, &format!("/repos/{repo}/issues/{number}"), None)
                .await?;
            if issue.get("pull_request").is_some() {
                return Err(bad(format!("#{number} is a pull request, not an issue")));
            }
            Ok(issue)
        }
        GithubOp::IssuesList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if let Some(state) = req.state {
                pairs.push(("state", state.as_github().to_owned()));
            }
            if let Some(labels) = &req.labels {
                pairs.push(("labels", labels.join(",")));
            }
            if let Some(assignee) = &req.assignee {
                pairs.push(("assignee", assignee.clone()));
            }
            if let Some(milestone) = req.milestone_number {
                pairs.push(("milestone", milestone.to_string()));
            }
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/issues{}", query_string(&pairs));
            let value = api.expect_ok(Method::GET, &path, None).await?;
            Ok(strip_pull_requests(value))
        }
        GithubOp::IssuesUpdate => {
            let number = need(req.issue_number, "issue_number")?;
            let mut body = Map::new();
            if let Some(title) = &req.title {
                body.insert("title".to_owned(), json!(title));
            }
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(state) = req.state {
                body.insert("state".to_owned(), json!(state.as_github()));
            }
            if let Some(labels) = &req.labels {
                body.insert("labels".to_owned(), json!(labels));
            }
            if let Some(assignees) = &req.assignees {
                body.insert("assignees".to_owned(), json!(assignees));
            }
            if req.clear_milestone == Some(true) {
                body.insert("milestone".to_owned(), Value::Null);
            } else if let Some(milestone) = req.milestone_number {
                body.insert("milestone".to_owned(), json!(milestone));
            }
            api.expect_ok(
                Method::PATCH,
                &format!("/repos/{repo}/issues/{number}"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::IssuesComment => {
            let number = need(req.issue_number, "issue_number")?;
            let text = need(req.body.as_deref(), "body")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/comments"),
                Some(&json!({ "body": text })),
            )
            .await
        }
        GithubOp::IssuesClose => {
            let number = need(req.issue_number, "issue_number")?;
            if let Some(text) = &req.body {
                api.expect_ok(
                    Method::POST,
                    &format!("/repos/{repo}/issues/{number}/comments"),
                    Some(&json!({ "body": text })),
                )
                .await?;
            }
            api.expect_ok(
                Method::PATCH,
                &format!("/repos/{repo}/issues/{number}"),
                Some(&json!({ "state": "closed" })),
            )
            .await
        }
        GithubOp::IssuesLabelsAdd => {
            let number = need(req.issue_number, "issue_number")?;
            let labels = need(req.labels.as_ref(), "labels")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/labels"),
                Some(&json!({ "labels": labels })),
            )
            .await?;
            read_back_issue(api, repo, number).await
        }
        GithubOp::IssuesLabelsRemove => {
            let number = need(req.issue_number, "issue_number")?;
            let labels = need(req.labels.as_ref(), "labels")?;
            for label in labels {
                let path = format!(
                    "/repos/{repo}/issues/{number}/labels/{}",
                    encode_segment(label)
                );
                api.expect_ok(Method::DELETE, &path, None).await?;
            }
            read_back_issue(api, repo, number).await
        }
        GithubOp::IssuesAssigneesAdd => {
            let number = need(req.issue_number, "issue_number")?;
            let assignees = need(req.assignees.as_ref(), "assignees")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/assignees"),
                Some(&json!({ "assignees": assignees })),
            )
            .await?;
            read_back_issue(api, repo, number).await
        }
        GithubOp::IssuesAssigneesRemove => {
            let number = need(req.issue_number, "issue_number")?;
            let assignees = need(req.assignees.as_ref(), "assignees")?;
            api.expect_ok(
                Method::DELETE,
                &format!("/repos/{repo}/issues/{number}/assignees"),
                Some(&json!({ "assignees": assignees })),
            )
            .await?;
            read_back_issue(api, repo, number).await
        }
        GithubOp::IssuesMilestonesList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if let Some(state) = req.state {
                pairs.push(("state", state.as_github().to_owned()));
            }
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/milestones{}", query_string(&pairs));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::IssuesMilestonesCreate => {
            let title = need(req.title.as_deref(), "title")?;
            let mut body = Map::new();
            body.insert("title".to_owned(), json!(title));
            if let Some(state) = req.state {
                body.insert("state".to_owned(), json!(state.as_github()));
            }
            if let Some(description) = &req.description {
                body.insert("description".to_owned(), json!(description));
            }
            if let Some(due_on) = &req.due_on {
                body.insert("due_on".to_owned(), json!(due_on));
            }
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/milestones"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::IssuesReopen => {
            let number = need(req.issue_number, "issue_number")?;
            api.expect_ok(
                Method::PATCH,
                &format!("/repos/{repo}/issues/{number}"),
                Some(&json!({ "state": "open" })),
            )
            .await
        }
        _ => Err(unexpected_op(req.op)),
    }
}

async fn read_back_issue(api: &Api<'_>, repo: &str, number: u32) -> Result<Value, AppError> {
    api.expect_ok(Method::GET, &format!("/repos/{repo}/issues/{number}"), None)
        .await
}

#[allow(clippy::too_many_lines)] // reason: one flat table of branch operations over the same API.
async fn branches_group(
    api: &Api<'_>,
    req: &GithubRequest,
    repo_meta: Option<&Value>,
) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::BranchesList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/branches{}", query_string(&pairs));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::BranchesGet => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let path = format!("/repos/{repo}/branches/{}", encode_path(&branch));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::BranchesCreate => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let sha = if let Some(sha) = &req.sha {
                sha.clone()
            } else {
                let base = if let Some(base) = &req.base {
                    normalize_branch(base)
                } else {
                    let meta = repo_meta.ok_or_else(|| {
                        AppError::Unavailable(
                            "repository metadata is missing for a branch create".to_owned(),
                        )
                    })?;
                    default_branch_name(meta)?.to_owned()
                };
                let ref_path = format!("/repos/{repo}/git/ref/heads/{}", encode_path(&base));
                let reference = api.expect_ok(Method::GET, &ref_path, None).await?;
                reference["object"]["sha"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        AppError::coded(
                            StatusCode::BAD_GATEWAY,
                            "github_api_error",
                            format!("GitHub returned no commit sha for base branch {base:?}"),
                        )
                    })?
            };
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/git/refs"),
                Some(&json!({
                    "ref": format!("refs/heads/{branch}"),
                    "sha": sha,
                })),
            )
            .await
        }
        GithubOp::BranchesClaim => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let existing_path = format!("/repos/{repo}/git/ref/heads/{}", encode_path(&branch));
            let existing = api.call(Method::GET, &existing_path, None).await?;
            if existing.status.is_success() {
                let existing_sha = existing.body["object"]["sha"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        AppError::coded(
                            StatusCode::BAD_GATEWAY,
                            "github_api_error",
                            format!(
                                "GitHub returned no head sha for existing branch {branch:?} on \
                                 {repo}"
                            ),
                        )
                    })?;
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "branch_exists",
                    format!(
                        "branch {branch:?} already exists on {repo} at {existing_sha}; refusing \
                         to claim it"
                    ),
                )
                .with_details(json!({
                    "repo": repo,
                    "branch": &branch,
                    "sha": &existing_sha,
                })));
            }
            if existing.status != StatusCode::NOT_FOUND {
                return Err(map_failure(&existing, &existing_path));
            }
            let base = if let Some(base) = &req.base {
                normalize_branch(base)
            } else {
                let meta = repo_meta.ok_or_else(|| {
                    AppError::Unavailable(
                        "repository metadata is missing for a branch claim".to_owned(),
                    )
                })?;
                default_branch_name(meta)?.to_owned()
            };
            let base_ref_path = format!("/repos/{repo}/git/ref/heads/{}", encode_path(&base));
            let base_ref = api.expect_ok(Method::GET, &base_ref_path, None).await?;
            let base_sha = base_ref["object"]["sha"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_GATEWAY,
                        "github_api_error",
                        format!("GitHub returned no commit sha for base branch {base:?}"),
                    )
                })?;
            let base_commit = api
                .expect_ok(
                    Method::GET,
                    &format!("/repos/{repo}/git/commits/{}", encode_path(&base_sha)),
                    None,
                )
                .await?;
            let tree_sha = base_commit["tree"]["sha"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_GATEWAY,
                        "github_api_error",
                        format!("GitHub returned no tree sha for base commit {base_sha:?}"),
                    )
                })?;
            let subject = req.message.as_deref().unwrap_or(LANE_MARKER_MESSAGE);
            let marker = create_signed_off_commit(api, repo, subject, &tree_sha, &base_sha).await?;
            let marker_sha = marker.sha;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/git/refs"),
                Some(&json!({
                    "ref": format!("refs/heads/{branch}"),
                    "sha": &marker_sha,
                })),
            )
            .await?;
            Ok(json!({
                "repo": repo,
                "branch": branch,
                "base": base,
                "base_sha": base_sha,
                "sha": marker_sha,
                "tree_sha": tree_sha,
                "message": marker.message,
                "signed_off_by": marker.signed_off_by,
                "created": true,
                "marker": true,
            }))
        }
        GithubOp::BranchesDelete => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let path = format!("/repos/{repo}/git/refs/heads/{}", encode_path(&branch));
            api.expect_ok(Method::DELETE, &path, None).await?;
            Ok(json!({ "deleted": true, "repo": repo, "branch": branch }))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

#[allow(clippy::too_many_lines)] // reason: one flat table of commit operations over the same API.
async fn commits_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::CommitsGet => {
            let sha = need(req.sha.as_deref(), "sha")?;
            let path = format!("/repos/{repo}/commits/{}", encode_path(sha));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::CommitsFiles => {
            let sha = need(req.sha.as_deref(), "sha")?;
            let path = format!("/repos/{repo}/commits/{}", encode_path(sha));
            let commit = api.expect_ok(Method::GET, &path, None).await?;
            let (files, truncated, total_files) =
                project_files(array_field(&commit, "files"), MAX_DIFF_FILES);
            Ok(json!({
                "repo": repo,
                "sha": commit
                    .get("sha")
                    .cloned()
                    .unwrap_or_else(|| json!(sha)),
                "files": files,
                "total_files": total_files,
                "truncated": truncated,
            }))
        }
        GithubOp::CommitsCompare => {
            let base = normalize_branch(need(req.base.as_deref(), "base")?);
            let head = normalize_branch(need(req.head.as_deref(), "head")?);
            let path = format!(
                "/repos/{repo}/compare/{}...{}",
                encode_path(&base),
                encode_path(&head)
            );
            let compared = api.expect_ok(Method::GET, &path, None).await?;
            let (files, files_truncated, _) =
                project_files(array_field(&compared, "files"), MAX_DIFF_FILES);
            let commit_items = array_field(&compared, "commits");
            let truncated = files_truncated || commit_items.len() > MAX_COMMITS_LIST;
            let commits: Vec<Value> = commit_items
                .iter()
                .take(MAX_COMMITS_LIST)
                .map(project_commit)
                .collect();
            Ok(json!({
                "repo": repo,
                "base": base,
                "head": head,
                "status": compared.get("status").cloned().unwrap_or(Value::Null),
                "ahead_by": compared.get("ahead_by").cloned().unwrap_or(Value::Null),
                "behind_by": compared.get("behind_by").cloned().unwrap_or(Value::Null),
                "total_commits": compared.get("total_commits").cloned().unwrap_or(Value::Null),
                "commits": commits,
                "files": files,
                "truncated": truncated,
            }))
        }
        GithubOp::CommitsCreateFileChanges => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let message = need(req.message.as_deref(), "message")?;
            let changes = need(req.changes.as_ref(), "changes")?;
            let expected_head_sha = req.expected_head_sha.as_deref();
            if let Some(expected) = expected_head_sha {
                validate_full_sha(FIELD_EXPECTED_HEAD_SHA, expected)?;
            }
            // Read the branch head before any write so a mismatched precondition writes nothing.
            let ref_path = format!("/repos/{repo}/git/ref/heads/{}", encode_path(&branch));
            let reference = api.expect_ok(Method::GET, &ref_path, None).await?;
            let head_sha = reference["object"]["sha"]
                .as_str()
                .ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_GATEWAY,
                        "github_api_error",
                        format!("GitHub returned no head sha for branch {branch:?}"),
                    )
                })?
                .to_owned();
            if let Some(expected) = expected_head_sha
                && !head_sha.eq_ignore_ascii_case(expected)
            {
                return Err(head_moved_error(repo, &branch, expected, Some(&head_sha)));
            }
            let commit_path = format!("/repos/{repo}/git/commits/{}", encode_path(&head_sha));
            let commit = api.expect_ok(Method::GET, &commit_path, None).await?;
            let base_tree = commit["tree"]["sha"]
                .as_str()
                .ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_GATEWAY,
                        "github_api_error",
                        format!("GitHub returned no tree for commit {head_sha}"),
                    )
                })?
                .to_owned();
            let mut entries = Vec::new();
            for change in changes {
                if change.delete {
                    entries.push(json!({
                        "path": change.path,
                        "mode": "100644",
                        "type": "blob",
                        "sha": Value::Null,
                    }));
                    continue;
                }
                let blob = api
                    .expect_ok(
                        Method::POST,
                        &format!("/repos/{repo}/git/blobs"),
                        Some(&json!({
                            "content": change.content,
                            "encoding": change.encoding.as_github(),
                        })),
                    )
                    .await?;
                let blob_sha = blob["sha"].as_str().ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_GATEWAY,
                        "github_api_error",
                        format!("GitHub returned no blob sha for {}", change.path),
                    )
                })?;
                entries.push(json!({
                    "path": change.path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": blob_sha,
                }));
            }
            let tree = api
                .expect_ok(
                    Method::POST,
                    &format!("/repos/{repo}/git/trees"),
                    Some(&json!({
                        "base_tree": base_tree,
                        "tree": entries,
                    })),
                )
                .await?;
            let tree_sha = tree["sha"].as_str().ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub returned no tree sha".to_owned(),
                )
            })?;
            // The new commit's parent is the head just checked (the expected head when one was
            // given); the ref move is conditional (`force: false`), so a push landing in the
            // window between this read and the ref update is refused rather than overwritten.
            let new_commit = api
                .expect_ok(
                    Method::POST,
                    &format!("/repos/{repo}/git/commits"),
                    Some(&json!({
                        "message": message,
                        "tree": tree_sha,
                        "parents": [head_sha.as_str()],
                    })),
                )
                .await?;
            let new_sha = new_commit["sha"].as_str().ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub returned no commit sha".to_owned(),
                )
            })?;
            let patch_path = format!("/repos/{repo}/git/refs/heads/{}", encode_path(&branch));
            let response = api
                .call(
                    Method::PATCH,
                    &patch_path,
                    Some(&json!({
                        "sha": new_sha,
                        "force": false,
                    })),
                )
                .await?;
            if !response.status.is_success() {
                if response.status == StatusCode::CONFLICT
                    || response.status == StatusCode::UNPROCESSABLE_ENTITY
                {
                    let current = current_branch_head(api, repo, &branch).await;
                    let expected = expected_head_sha.unwrap_or(&head_sha);
                    return Err(head_moved_error(
                        repo,
                        &branch,
                        expected,
                        current.as_deref(),
                    ));
                }
                return Err(map_failure(&response, &patch_path));
            }
            let updated_ref = response.body;
            Ok(json!({
                "repo": repo,
                "branch": branch,
                "expected_head_sha": expected_head_sha,
                "commit": new_commit,
                "ref": updated_ref,
            }))
        }
        GithubOp::CommitsChecks => {
            let sha = need(req.sha.as_deref(), "sha")?;
            let (check_runs, combined) = fetch_checks(api, repo, sha).await?;
            let mut summary = evaluate_checks(
                &check_runs,
                &combined,
                req.expected_checks,
                req.required_checks.as_deref().unwrap_or(&[]),
            );
            if let Some(object) = summary.as_object_mut() {
                object.insert("repo".to_owned(), json!(repo));
                object.insert("sha".to_owned(), json!(sha));
                object.insert(
                    "checks".to_owned(),
                    check_runs.iter().map(check_row).collect(),
                );
                object.insert("combined_status".to_owned(), status_rows(&combined));
            }
            Ok(summary)
        }
        _ => Err(unexpected_op(req.op)),
    }
}

/// Fetch all check runs (bounded pages) and the combined commit status for one commit sha.
async fn fetch_checks(
    api: &Api<'_>,
    repo: &str,
    sha: &str,
) -> Result<(Vec<Value>, Value), AppError> {
    let mut check_runs: Vec<Value> = Vec::new();
    let mut page = 1u32;
    loop {
        let path = format!(
            "/repos/{repo}/commits/{}/check-runs?per_page=100&page={page}",
            encode_path(sha)
        );
        let body = api.expect_ok(Method::GET, &path, None).await?;
        let runs = body["check_runs"].as_array().cloned().unwrap_or_default();
        let count = runs.len();
        check_runs.extend(runs);
        let total = body["total_count"]
            .as_u64()
            .unwrap_or(u64::try_from(check_runs.len()).unwrap_or(u64::MAX));
        if count < usize::try_from(MAX_PER_PAGE).unwrap_or(usize::MAX)
            || u64::try_from(check_runs.len()).unwrap_or(u64::MAX) >= total
            || page >= 10
        {
            break;
        }
        page += 1;
    }
    let combined = api
        .expect_ok(
            Method::GET,
            &format!("/repos/{repo}/commits/{}/status", encode_path(sha)),
            None,
        )
        .await?;
    Ok((check_runs, combined))
}

#[allow(clippy::too_many_lines)] // reason: one flat table of pull request operations over the same API.
async fn pulls_group(
    api: &Api<'_>,
    req: &GithubRequest,
    repo_meta: Option<&Value>,
) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::PullsCreate => {
            let title = need(req.title.as_deref(), "title")?;
            let head = pr_head_ref(need(req.head.as_deref(), "head")?);
            let base = if let Some(base) = &req.base {
                normalize_branch(base)
            } else {
                let meta = repo_meta.ok_or_else(|| {
                    AppError::Unavailable(
                        "repository metadata is missing for a pull request create".to_owned(),
                    )
                })?;
                default_branch_name(meta)?.to_owned()
            };
            let mut body = Map::new();
            body.insert("title".to_owned(), json!(title));
            body.insert("head".to_owned(), json!(head));
            body.insert("base".to_owned(), json!(base));
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(draft) = req.draft {
                body.insert("draft".to_owned(), json!(draft));
            }
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/pulls"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::PullsGet => {
            let number = need(req.pull_number, "pull_number")?;
            api.expect_ok(Method::GET, &format!("/repos/{repo}/pulls/{number}"), None)
                .await
        }
        GithubOp::PullsFiles => {
            let number = need(req.pull_number, "pull_number")?;
            let per_page = MAX_PER_PAGE;
            let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
            let mut page = 1u32;
            let mut raw_files: Vec<Value> = Vec::new();
            let mut truncated = false;
            loop {
                let path =
                    format!("/repos/{repo}/pulls/{number}/files?per_page={per_page}&page={page}");
                let body = api.expect_ok(Method::GET, &path, None).await?;
                let Some(batch) = body.as_array() else {
                    break;
                };
                let batch_len = batch.len();
                let remaining = MAX_DIFF_FILES.saturating_sub(raw_files.len());
                if batch_len > remaining {
                    raw_files.extend_from_slice(&batch[..remaining]);
                    truncated = true;
                    break;
                }
                raw_files.extend_from_slice(batch);
                if batch_len < per_page_usize {
                    break;
                }
                if raw_files.len() >= MAX_DIFF_FILES {
                    // The page filled the cap; probe once so `truncated` names whether more exist.
                    let probe_path = format!(
                        "/repos/{repo}/pulls/{number}/files?per_page={per_page}&page={}",
                        page.saturating_add(1)
                    );
                    let probe = api.expect_ok(Method::GET, &probe_path, None).await?;
                    truncated = probe.as_array().is_some_and(|items| !items.is_empty());
                    break;
                }
                page = page.saturating_add(1);
                if page > MAX_PAGE {
                    truncated = true;
                    break;
                }
            }
            let (files, patch_truncated, _) = project_files(&raw_files, MAX_DIFF_FILES);
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "files": files,
                "truncated": truncated || patch_truncated,
            }))
        }
        GithubOp::PullsList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if let Some(state) = req.state {
                pairs.push(("state", state.as_github().to_owned()));
            }
            if let Some(head) = &req.head {
                pairs.push(("head", head.trim().to_owned()));
            }
            if let Some(base) = &req.base {
                pairs.push(("base", normalize_branch(base)));
            }
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/pulls{}", query_string(&pairs));
            let mut pulls = api.expect_ok(Method::GET, &path, None).await?;
            for pull in pulls.as_array_mut().into_iter().flatten() {
                name_repositories(pull);
            }
            Ok(pulls)
        }
        GithubOp::PullsListFiles => {
            let number = need(req.pull_number, "pull_number")?;
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/pulls/{number}/files{}", query_string(&pairs));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::PullsCommitsList => {
            let number = need(req.pull_number, "pull_number")?;
            let per_page = req.per_page.unwrap_or(MAX_PER_PAGE);
            let page = req.page.unwrap_or(1);
            let path =
                format!("/repos/{repo}/pulls/{number}/commits?per_page={per_page}&page={page}");
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let items: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
            let truncated = items.len() > MAX_COMMITS_LIST;
            let commits: Vec<Value> = items
                .iter()
                .take(MAX_COMMITS_LIST)
                .map(project_commit)
                .collect();
            let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
            let next = (items.len() >= per_page_usize && page < MAX_PAGE)
                .then_some(page.saturating_add(1));
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "commits": commits,
                "page": page,
                "per_page": per_page,
                "next": next,
                "truncated": truncated,
            }))
        }
        GithubOp::PullsUpdate => {
            let number = need(req.pull_number, "pull_number")?;
            let mut body = Map::new();
            if let Some(title) = &req.title {
                body.insert("title".to_owned(), json!(title));
            }
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(state) = req.state {
                body.insert("state".to_owned(), json!(state.as_github()));
            }
            if let Some(base) = &req.base {
                body.insert("base".to_owned(), json!(normalize_branch(base)));
            }
            api.expect_ok(
                Method::PATCH,
                &format!("/repos/{repo}/pulls/{number}"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::PullsReview => {
            let number = need(req.pull_number, "pull_number")?;
            let event = need(req.review_event, "review_event")?;
            let mut body = Map::new();
            body.insert("event".to_owned(), json!(event.as_github()));
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(sha) = &req.sha {
                body.insert("commit_id".to_owned(), json!(sha));
            }
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/pulls/{number}/reviews"),
                Some(&Value::Object(body)),
            )
            .await
        }
        GithubOp::PullsComment => {
            let number = need(req.pull_number, "pull_number")?;
            let text = need(req.body.as_deref(), "body")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/comments"),
                Some(&json!({ "body": text })),
            )
            .await
        }
        GithubOp::PullsChecks => {
            let number = need(req.pull_number, "pull_number")?;
            let pull = api
                .expect_ok(Method::GET, &format!("/repos/{repo}/pulls/{number}"), None)
                .await?;
            let head_sha = pull["head"]["sha"].as_str().ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    format!("GitHub returned no head sha for pull request #{number}"),
                )
            })?;
            let (check_runs, combined) = fetch_checks(api, repo, head_sha).await?;
            let mut summary = evaluate_checks(
                &check_runs,
                &combined,
                req.expected_checks,
                req.required_checks.as_deref().unwrap_or(&[]),
            );
            if let Some(object) = summary.as_object_mut() {
                object.insert("pr_number".to_owned(), json!(number));
                object.insert("head_sha".to_owned(), json!(head_sha));
                object.insert(
                    "checks".to_owned(),
                    check_runs.iter().map(check_row).collect(),
                );
                object.insert("combined_status".to_owned(), status_rows(&combined));
            }
            Ok(summary)
        }
        GithubOp::PullsMarkReady => {
            let number = need(req.pull_number, "pull_number")?;
            set_pull_draft_state(api, repo, number, false).await
        }
        GithubOp::PullsMerge => {
            let number = need(req.pull_number, "pull_number")?;
            let mut body = Map::new();
            if let Some(method) = req.merge_method {
                body.insert("merge_method".to_owned(), json!(method.as_github()));
            }
            if let Some(title) = &req.commit_title {
                body.insert("commit_title".to_owned(), json!(title));
            }
            if let Some(message) = &req.commit_message {
                body.insert("commit_message".to_owned(), json!(message));
            }
            if let Some(sha) = &req.sha {
                body.insert("sha".to_owned(), json!(sha));
            }
            api.expect_ok(
                Method::PUT,
                &format!("/repos/{repo}/pulls/{number}/merge"),
                Some(&Value::Object(body)),
            )
            .await
        }
        _ => Err(unexpected_op(req.op)),
    }
}

#[allow(clippy::too_many_lines)] // reason: one flat table of Actions run operations over the same API.
async fn actions_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::ActionsRunsList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if let Some(branch) = &req.branch {
                pairs.push(("branch", normalize_branch(branch)));
            }
            if let Some(status) = &req.status {
                pairs.push(("status", status.clone()));
            }
            if let Some(event) = &req.event {
                pairs.push(("event", event.clone()));
            }
            if let Some(head_sha) = &req.head_sha {
                pairs.push(("head_sha", head_sha.clone()));
            }
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/actions/runs{}", query_string(&pairs));
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let rows: Vec<Value> = array_field(&body, "workflow_runs")
                .iter()
                .map(run_row)
                .collect();
            Ok(json!({"total_count": body["total_count"], "workflow_runs": rows}))
        }
        GithubOp::ActionsRunsGet => {
            let run_id = need(req.run_id, "run_id")?;
            let run = api
                .expect_ok(
                    Method::GET,
                    &format!("/repos/{repo}/actions/runs/{run_id}"),
                    None,
                )
                .await?;
            let mut jobs: Vec<Value> = Vec::new();
            let mut page = 1u32;
            let total = loop {
                let path =
                    format!("/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100&page={page}");
                let body = api.expect_ok(Method::GET, &path, None).await?;
                let total = body["total_count"].as_u64().unwrap_or(0);
                let items = body["jobs"].as_array().cloned().unwrap_or_default();
                let count = items.len();
                jobs.extend(items);
                if count < usize::try_from(MAX_PER_PAGE).unwrap_or(usize::MAX)
                    || u64::try_from(jobs.len()).unwrap_or(u64::MAX) >= total
                    || page >= 10
                {
                    break total;
                }
                page += 1;
            };
            match run {
                Value::Object(mut object) => {
                    object.insert("jobs".to_owned(), Value::Array(jobs));
                    object.insert("jobs_total_count".to_owned(), json!(total));
                    Ok(Value::Object(object))
                }
                other => Ok(json!({ "run": other, "jobs": jobs, "jobs_total_count": total })),
            }
        }
        GithubOp::ActionsRunsLogs => {
            let run_id = need(req.run_id, "run_id")?;
            run_logs_document(api, repo, run_id).await
        }
        GithubOp::ActionsRunsRerun | GithubOp::ActionsRunsRerunFailed => {
            let run_id = need(req.run_id, "run_id")?;
            let failed_only = req.op == GithubOp::ActionsRunsRerunFailed;
            let endpoint = if failed_only {
                "rerun-failed-jobs"
            } else {
                "rerun"
            };
            let body = req
                .enable_debug_logging
                .map(|flag| json!({ "enable_debug_logging": flag }));
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/actions/runs/{run_id}/{endpoint}"),
                body.as_ref(),
            )
            .await?;
            Ok(json!({
                "rerun": true,
                "repo": repo,
                "run_id": run_id,
                "failed_only": failed_only,
            }))
        }
        GithubOp::ActionsRunsCancel => {
            let run_id = need(req.run_id, "run_id")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/actions/runs/{run_id}/cancel"),
                None,
            )
            .await?;
            Ok(json!({ "cancelled": true, "repo": repo, "run_id": run_id }))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

#[allow(clippy::too_many_lines)] // reason: one flat table of workflow operations over the same API.
async fn workflows_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::WorkflowsList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/actions/workflows{}", query_string(&pairs));
            api.expect_ok(Method::GET, &path, None).await
        }
        GithubOp::WorkflowsDispatch => {
            let workflow_id = need(req.workflow_id.as_deref(), "workflow_id")?;
            let git_ref = need(req.git_ref.as_deref(), "ref")?;
            let mut body = Map::new();
            body.insert("ref".to_owned(), json!(git_ref));
            if let Some(inputs) = &req.inputs
                && !inputs.is_empty()
            {
                body.insert("inputs".to_owned(), json!(inputs));
            }
            let path = format!(
                "/repos/{repo}/actions/workflows/{}/dispatches",
                encode_segment(workflow_id)
            );
            api.expect_ok(Method::POST, &path, Some(&Value::Object(body)))
                .await?;
            Ok(json!({
                "dispatched": true,
                "repo": repo,
                "workflow_id": workflow_id,
                "ref": git_ref,
            }))
        }
        GithubOp::WorkflowsEnable => {
            let workflow_id = need(req.workflow_id.as_deref(), "workflow_id")?;
            let path = format!(
                "/repos/{repo}/actions/workflows/{}/enable",
                encode_segment(workflow_id)
            );
            api.expect_ok(Method::PUT, &path, None).await?;
            Ok(json!({ "enabled": true, "repo": repo, "workflow_id": workflow_id }))
        }
        GithubOp::WorkflowsDisable => {
            let workflow_id = need(req.workflow_id.as_deref(), "workflow_id")?;
            let path = format!(
                "/repos/{repo}/actions/workflows/{}/disable",
                encode_segment(workflow_id)
            );
            api.expect_ok(Method::PUT, &path, None).await?;
            Ok(json!({ "disabled": true, "repo": repo, "workflow_id": workflow_id }))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// U12: review threads, PR metadata, merge controls, closure, CI details, releases/rules
// ─────────────────────────────────────────────────────────────────────────────

async fn read_back_pull(api: &Api<'_>, repo: &str, number: u32) -> Result<Value, AppError> {
    api.expect_ok(Method::GET, &format!("/repos/{repo}/pulls/{number}"), None)
        .await
}

fn split_repo(repo: &str) -> Result<(&str, &str), AppError> {
    repo.split_once('/')
        .ok_or_else(|| bad(format!("repo {repo:?} must be exactly `owner/name`")))
}

const REVIEW_THREADS_QUERY: &str = r"query ReviewThreads($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id isResolved isOutdated path line originalLine startLine
          comments(first: 100) {
            nodes { databaseId author { login } body createdAt path line state url }
          }
        }
      }
    }
  }
}";

const REVIEW_THREAD_NODE_QUERY: &str = r"query ReviewThread($id: ID!) {
  node(id: $id) {
    ... on PullRequestReviewThread {
      id isResolved isOutdated path line originalLine startLine
      pullRequest { number repository { nameWithOwner } }
      comments(first: 100) {
        nodes { databaseId author { login } body createdAt path line state url }
      }
    }
  }
}";

const RESOLVE_THREAD_MUTATION: &str = r"mutation ResolveReviewThread($threadId: ID!) {
  resolveReviewThread(input: {threadId: $threadId}) {
    thread { id isResolved }
  }
}";

const UNRESOLVE_THREAD_MUTATION: &str = r"mutation UnresolveReviewThread($threadId: ID!) {
  unresolveReviewThread(input: {threadId: $threadId}) {
    thread { id isResolved }
  }
}";

const CONVERT_PULL_TO_DRAFT_MUTATION: &str = r"mutation ConvertPullRequestToDraft($pullRequestId: ID!) {
  convertPullRequestToDraft(input: {pullRequestId: $pullRequestId}) {
    pullRequest { id isDraft }
  }
}";

const MARK_PULL_READY_MUTATION: &str = r"mutation MarkPullRequestReadyForReview($pullRequestId: ID!) {
  markPullRequestReadyForReview(input: {pullRequestId: $pullRequestId}) {
    pullRequest { id isDraft }
  }
}";

const PULL_NODE_ID_QUERY: &str = r"query PullNodeId($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) { id }
  }
}";

const ENABLE_AUTO_MERGE_MUTATION: &str = r"mutation EnableAutoMerge($pullRequestId: ID!, $mergeMethod: PullRequestMergeMethod) {
  enablePullRequestAutoMerge(input: {pullRequestId: $pullRequestId, mergeMethod: $mergeMethod}) {
    pullRequest { number autoMergeRequest { enabledAt mergeMethod } }
  }
}";

const DISABLE_AUTO_MERGE_MUTATION: &str = r"mutation DisableAutoMerge($pullRequestId: ID!) {
  disablePullRequestAutoMerge(input: {pullRequestId: $pullRequestId}) {
    pullRequest { number autoMergeRequest { enabledAt mergeMethod } }
  }
}";

/// `EnqueuePullRequestPayload` exposes only `clientMutationId` and `mergeQueueEntry`
/// (introspected 2026-12-25): selecting `pullRequest` on the payload is a schema error.
const ENQUEUE_PULL_MUTATION: &str = r"mutation EnqueuePullRequest($pullRequestId: ID!) {
  enqueuePullRequest(input: {pullRequestId: $pullRequestId}) {
    mergeQueueEntry { id position state }
  }
}";

/// `DequeuePullRequestPayload` exposes only `clientMutationId` and `mergeQueueEntry`.
const DEQUEUE_PULL_MUTATION: &str = r"mutation DequeuePullRequest($id: ID!) {
  dequeuePullRequest(input: {id: $id}) {
    mergeQueueEntry { id position state }
  }
}";

const MERGE_CONTROL_STATE_QUERY: &str = r"query MergeControlState($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      id number state
      autoMergeRequest { enabledAt mergeMethod }
      mergeQueueEntry { id position state }
    }
  }
}";

fn project_review_thread(node: &Value) -> (Value, bool) {
    let mut truncated = false;
    let mut comments = Vec::new();
    if let Some(items) = node
        .get("comments")
        .and_then(|comments| comments.get("nodes"))
        .and_then(Value::as_array)
    {
        if items.len() > MAX_THREAD_COMMENTS {
            truncated = true;
        }
        for comment in items.iter().take(MAX_THREAD_COMMENTS) {
            let raw = comment
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let (body, clipped) = clip_text(raw, MAX_BODY_BYTES);
            if clipped {
                truncated = true;
            }
            comments.push(json!({
                "id": comment.get("databaseId").cloned().unwrap_or(Value::Null),
                "author": comment
                    .get("author")
                    .and_then(|author| author.get("login"))
                    .cloned()
                    .unwrap_or(Value::Null),
                "body": body,
                "created_at": comment.get("createdAt").cloned().unwrap_or(Value::Null),
                "path": comment.get("path").cloned().unwrap_or(Value::Null),
                "line": comment.get("line").cloned().unwrap_or(Value::Null),
                "state": comment.get("state").cloned().unwrap_or(Value::Null),
                "url": comment.get("url").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    (
        json!({
            "id": node.get("id").cloned().unwrap_or(Value::Null),
            "resolved": node.get("isResolved").cloned().unwrap_or(Value::Bool(false)),
            "outdated": node.get("isOutdated").cloned().unwrap_or(Value::Bool(false)),
            "path": node.get("path").cloned().unwrap_or(Value::Null),
            "line": node.get("line").cloned().unwrap_or(Value::Null),
            "start_line": node.get("startLine").cloned().unwrap_or(Value::Null),
            "original_line": node.get("originalLine").cloned().unwrap_or(Value::Null),
            "comments": comments,
        }),
        truncated,
    )
}

fn thread_response(
    repo: &str,
    pull_number: Option<u32>,
    mut thread: Value,
    truncated: bool,
) -> Value {
    if let Some(object) = thread.as_object_mut() {
        object.insert("repo".to_owned(), json!(repo));
        object.insert("pull_number".to_owned(), json!(pull_number));
        object.insert("truncated".to_owned(), json!(truncated));
    }
    thread
}

async fn fetch_review_threads(
    api: &Api<'_>,
    repo: &str,
    number: u32,
) -> Result<(Vec<Value>, bool), AppError> {
    let (owner, name) = split_repo(repo)?;
    let mut threads: Vec<Value> = Vec::new();
    let mut after = Value::Null;
    let mut page = 0u32;
    let mut truncated = false;
    loop {
        page += 1;
        let body = api
            .graphql(
                REVIEW_THREADS_QUERY,
                json!({
                    "owner": owner,
                    "name": name,
                    "number": number,
                    "after": after.clone(),
                }),
            )
            .await?;
        let connection = &body["data"]["repository"]["pullRequest"]["reviewThreads"];
        let nodes = connection["nodes"].as_array().cloned().unwrap_or_default();
        let remaining = MAX_REVIEW_THREADS.saturating_sub(threads.len());
        if nodes.len() > remaining {
            threads.extend(nodes.into_iter().take(remaining));
            truncated = true;
            break;
        }
        threads.extend(nodes);
        let has_next = connection["pageInfo"]["hasNextPage"]
            .as_bool()
            .unwrap_or(false);
        if !has_next {
            break;
        }
        let cursor = connection["pageInfo"]["endCursor"].clone();
        if cursor.is_null() || page >= 10 {
            truncated = true;
            break;
        }
        after = cursor;
    }
    Ok((threads, truncated))
}

async fn fetch_review_thread_node(api: &Api<'_>, thread_id: &str) -> Result<Value, AppError> {
    let body = api
        .graphql(REVIEW_THREAD_NODE_QUERY, json!({ "id": thread_id }))
        .await?;
    let node = body["data"]["node"].clone();
    if node.is_null() {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "github_not_found",
            format!("review thread {thread_id} was not found"),
        ));
    }
    Ok(node)
}

/// Whether a fetched review thread node belongs to `repo` pull request `number`.
fn review_thread_in_pr(node: &Value, repo: &str, number: u32) -> bool {
    let actual_number = node.pointer("/pullRequest/number").and_then(Value::as_u64);
    let actual_repo = node
        .pointer("/pullRequest/repository/nameWithOwner")
        .and_then(Value::as_str);
    actual_number == Some(u64::from(number))
        && actual_repo.is_some_and(|name| name.eq_ignore_ascii_case(repo))
}

/// Fetch a review thread and refuse it unless it belongs to `repo` pull request `number`,
/// before any mutation or reply. A foreign thread is a typed 403 naming no foreign content.
async fn fetch_scoped_review_thread(
    api: &Api<'_>,
    repo: &str,
    number: u32,
    thread_id: &str,
) -> Result<Value, AppError> {
    let node = fetch_review_thread_node(api, thread_id).await?;
    if !review_thread_in_pr(&node, repo, number) {
        return Err(permission_denied(format!(
            "review thread {thread_id} does not belong to {repo}#{number}; refused before any change"
        )));
    }
    Ok(node)
}

/// Find the review thread on a pull request that contains `comment_id`, paging through every
/// thread rather than stopping at the list cap (so a late thread is not a spurious 404).
async fn find_review_thread_by_comment(
    api: &Api<'_>,
    repo: &str,
    number: u32,
    comment_id: u64,
) -> Result<Option<Value>, AppError> {
    let (owner, name) = split_repo(repo)?;
    let mut after = Value::Null;
    let mut page = 0u32;
    loop {
        page = page.saturating_add(1);
        let body = api
            .graphql(
                REVIEW_THREADS_QUERY,
                json!({
                    "owner": owner,
                    "name": name,
                    "number": number,
                    "after": after.clone(),
                }),
            )
            .await?;
        let connection = &body["data"]["repository"]["pullRequest"]["reviewThreads"];
        if let Some(thread) = connection["nodes"].as_array().and_then(|nodes| {
            nodes
                .iter()
                .find(|thread| thread_contains_comment(thread, comment_id))
        }) {
            return Ok(Some(thread.clone()));
        }
        let has_next = connection["pageInfo"]["hasNextPage"]
            .as_bool()
            .unwrap_or(false);
        if !has_next {
            return Ok(None);
        }
        let cursor = connection["pageInfo"]["endCursor"].clone();
        if cursor.is_null() {
            return Ok(None);
        }
        if page >= MAX_REVIEW_THREAD_LOOKUP_PAGES {
            return Err(AppError::coded(
                StatusCode::UNPROCESSABLE_ENTITY,
                "github_api_error",
                format!(
                    "review thread lookup for comment {comment_id} exceeded \
                     {MAX_REVIEW_THREAD_LOOKUP_PAGES} pages"
                ),
            ));
        }
        after = cursor;
    }
}

fn thread_contains_comment(thread: &Value, comment_id: u64) -> bool {
    thread
        .get("comments")
        .and_then(|comments| comments.get("nodes"))
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|comment| {
                comment.get("databaseId").and_then(Value::as_u64) == Some(comment_id)
            })
        })
}

fn project_rest_review_comment(comment: &Value) -> (Value, bool) {
    let raw = comment
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (body, truncated) = clip_text(raw, MAX_BODY_BYTES);
    (
        json!({
            "id": comment.get("id").cloned().unwrap_or(Value::Null),
            "author": comment
                .get("user")
                .and_then(|user| user.get("login"))
                .cloned()
                .unwrap_or(Value::Null),
            "body": body,
            "path": comment.get("path").cloned().unwrap_or(Value::Null),
            "line": comment.get("line").cloned().unwrap_or(Value::Null),
            "original_line": comment.get("original_line").cloned().unwrap_or(Value::Null),
            "start_line": comment.get("start_line").cloned().unwrap_or(Value::Null),
            "state": comment.get("state").cloned().unwrap_or(Value::Null),
            "pull_request_review_id": comment
                .get("pull_request_review_id")
                .cloned()
                .unwrap_or(Value::Null),
            "in_reply_to_id": comment
                .get("in_reply_to_id")
                .cloned()
                .unwrap_or(Value::Null),
            "created_at": comment.get("created_at").cloned().unwrap_or(Value::Null),
            "html_url": comment.get("html_url").cloned().unwrap_or(Value::Null),
        }),
        truncated,
    )
}

fn project_review(review: &Value) -> (Value, bool) {
    let raw = review
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (body, truncated) = clip_text(raw, MAX_BODY_BYTES);
    (
        json!({
            "id": review.get("id").cloned().unwrap_or(Value::Null),
            "author": review
                .get("user")
                .and_then(|user| user.get("login"))
                .cloned()
                .unwrap_or(Value::Null),
            "state": review.get("state").cloned().unwrap_or(Value::Null),
            "body": body,
            "commit_id": review.get("commit_id").cloned().unwrap_or(Value::Null),
            "submitted_at": review.get("submitted_at").cloned().unwrap_or(Value::Null),
            "html_url": review.get("html_url").cloned().unwrap_or(Value::Null),
        }),
        truncated,
    )
}

#[allow(clippy::too_many_lines)] // reason: one flat table of review operations over the same API.
async fn review_threads_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::PullsReviewsList => {
            let number = need(req.pull_number, "pull_number")?;
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!(
                "/repos/{repo}/pulls/{number}/reviews{}",
                query_string(&pairs)
            );
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let items: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
            let mut truncated = items.len() > MAX_THREAD_COMMENTS;
            let mut reviews = Vec::with_capacity(items.len().min(MAX_THREAD_COMMENTS));
            for item in items.iter().take(MAX_THREAD_COMMENTS) {
                let (projected, clipped) = project_review(item);
                if clipped {
                    truncated = true;
                }
                reviews.push(projected);
            }
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "reviews": reviews,
                "total": items.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::PullsReviewCommentsList => {
            let number = need(req.pull_number, "pull_number")?;
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!(
                "/repos/{repo}/pulls/{number}/comments{}",
                query_string(&pairs)
            );
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let items: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
            let mut truncated = items.len() > MAX_THREAD_COMMENTS;
            let mut comments = Vec::with_capacity(items.len().min(MAX_THREAD_COMMENTS));
            for item in items.iter().take(MAX_THREAD_COMMENTS) {
                let (projected, clipped) = project_rest_review_comment(item);
                if clipped {
                    truncated = true;
                }
                comments.push(projected);
            }
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "comments": comments,
                "total": items.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::PullsReviewThreadsList => {
            let number = need(req.pull_number, "pull_number")?;
            let (raw_threads, mut truncated) = fetch_review_threads(api, repo, number).await?;
            let mut threads = Vec::with_capacity(raw_threads.len());
            for node in &raw_threads {
                let (projected, clipped) = project_review_thread(node);
                if clipped {
                    truncated = true;
                }
                threads.push(projected);
            }
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "threads": threads,
                "total": threads.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::PullsReviewThreadReply => {
            let number = need(req.pull_number, "pull_number")?;
            let text = need(req.body.as_deref(), "body")?;
            let (thread_id, comment_id) = if let Some(thread_id) = req.thread_id.as_deref() {
                let node = fetch_scoped_review_thread(api, repo, number, thread_id).await?;
                let comment_id = node
                    .get("comments")
                    .and_then(|comments| comments.get("nodes"))
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|comment| comment.get("databaseId"))
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        AppError::coded(
                            StatusCode::NOT_FOUND,
                            "github_not_found",
                            format!("review thread {thread_id} has no comment to reply to"),
                        )
                    })?;
                (thread_id.to_owned(), comment_id)
            } else if let Some(comment_id) = req.comment_id {
                let thread = find_review_thread_by_comment(api, repo, number, comment_id)
                    .await?
                    .ok_or_else(|| {
                        AppError::coded(
                            StatusCode::NOT_FOUND,
                            "github_not_found",
                            format!(
                                "review comment {comment_id} was not found on pull request #{number}"
                            ),
                        )
                    })?;
                let thread_id = thread
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        AppError::coded(
                            StatusCode::BAD_GATEWAY,
                            "github_api_error",
                            format!("GitHub returned no node id for review comment {comment_id}"),
                        )
                    })?;
                (thread_id, comment_id)
            } else {
                return Err(bad(
                    "pulls_review_thread_reply takes exactly one of comment_id or thread_id"
                        .to_owned(),
                ));
            };
            let reply = api
                .expect_ok(
                    Method::POST,
                    &format!("/repos/{repo}/pulls/{number}/comments/{comment_id}/replies"),
                    Some(&json!({ "body": text })),
                )
                .await?;
            let node = fetch_scoped_review_thread(api, repo, number, &thread_id).await?;
            let (projected, truncated) = project_review_thread(&node);
            let mut response = thread_response(repo, Some(number), projected, truncated);
            if let Some(object) = response.as_object_mut() {
                let (reply_projection, _) = project_rest_review_comment(&reply);
                object.insert("reply".to_owned(), reply_projection);
            }
            Ok(response)
        }
        GithubOp::PullsReviewThreadResolve | GithubOp::PullsReviewThreadUnresolve => {
            let thread_id = need(req.thread_id.as_deref(), "thread_id")?;
            let number = need(req.pull_number, "pull_number")?;
            fetch_scoped_review_thread(api, repo, number, thread_id).await?;
            let mutation = if req.op == GithubOp::PullsReviewThreadResolve {
                RESOLVE_THREAD_MUTATION
            } else {
                UNRESOLVE_THREAD_MUTATION
            };
            api.graphql(mutation, json!({ "threadId": thread_id }))
                .await?;
            let node = fetch_scoped_review_thread(api, repo, number, thread_id).await?;
            let (projected, truncated) = project_review_thread(&node);
            Ok(thread_response(repo, Some(number), projected, truncated))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

async fn fetch_pull_node_id(api: &Api<'_>, repo: &str, number: u32) -> Result<String, AppError> {
    let (owner, name) = split_repo(repo)?;
    let body = api
        .graphql(
            PULL_NODE_ID_QUERY,
            json!({ "owner": owner, "name": name, "number": number }),
        )
        .await?;
    body["data"]["repository"]["pullRequest"]["id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("GitHub returned no node id for pull request #{number}"),
            )
        })
}

/// Convert a pull request to draft or mark it ready with GitHub's GraphQL mutations (the REST
/// `draft` field on PATCH is ignored by GitHub) and return the pull request read back over REST.
async fn set_pull_draft_state(
    api: &Api<'_>,
    repo: &str,
    number: u32,
    draft: bool,
) -> Result<Value, AppError> {
    let pull_id = fetch_pull_node_id(api, repo, number).await?;
    let mutation = if draft {
        CONVERT_PULL_TO_DRAFT_MUTATION
    } else {
        MARK_PULL_READY_MUTATION
    };
    api.graphql(mutation, json!({ "pullRequestId": pull_id }))
        .await?;
    read_back_pull(api, repo, number).await
}

async fn read_merge_control_state(
    api: &Api<'_>,
    repo: &str,
    number: u32,
) -> Result<Value, AppError> {
    let (owner, name) = split_repo(repo)?;
    let body = api
        .graphql(
            MERGE_CONTROL_STATE_QUERY,
            json!({ "owner": owner, "name": name, "number": number }),
        )
        .await?;
    Ok(body["data"]["repository"]["pullRequest"].clone())
}

fn project_merge_controls(pull: &Value) -> Value {
    let auto_merge = match pull.get("autoMergeRequest") {
        Some(Value::Object(object)) => json!({
            "enabled_at": object.get("enabledAt").cloned().unwrap_or(Value::Null),
            "merge_method": object.get("mergeMethod").cloned().unwrap_or(Value::Null),
        }),
        _ => Value::Null,
    };
    let queue_entry = match pull.get("mergeQueueEntry") {
        Some(Value::Object(object)) => json!({
            "id": object.get("id").cloned().unwrap_or(Value::Null),
            "position": object.get("position").cloned().unwrap_or(Value::Null),
            "state": object.get("state").cloned().unwrap_or(Value::Null),
        }),
        _ => Value::Null,
    };
    let auto_merge_enabled = !auto_merge.is_null();
    let merge_queue_enqueued = !queue_entry.is_null();
    json!({
        "state": pull.get("state").cloned().unwrap_or(Value::Null),
        "auto_merge": auto_merge,
        "auto_merge_enabled": auto_merge_enabled,
        "merge_queue_entry": queue_entry,
        "merge_queue_enqueued": merge_queue_enqueued,
    })
}

fn merge_control_response(repo: &str, number: u32, action: &str, state: &Value) -> Value {
    let mut projected = project_merge_controls(state);
    if let Some(object) = projected.as_object_mut() {
        object.insert("repo".to_owned(), json!(repo));
        object.insert("pull_number".to_owned(), json!(number));
        object.insert("action".to_owned(), json!(action));
    }
    projected
}

#[allow(clippy::too_many_lines)] // reason: one flat table of PR metadata and merge-control operations.
async fn pull_controls_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::PullsReviewersRequest => {
            let number = need(req.pull_number, "pull_number")?;
            let reviewers = need(req.reviewers.as_ref(), "reviewers")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/pulls/{number}/requested_reviewers"),
                Some(&json!({ "reviewers": reviewers })),
            )
            .await?;
            read_back_pull(api, repo, number).await
        }
        GithubOp::PullsAssigneesAdd => {
            let number = need(req.pull_number, "pull_number")?;
            let assignees = need(req.assignees.as_ref(), "assignees")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/assignees"),
                Some(&json!({ "assignees": assignees })),
            )
            .await?;
            read_back_pull(api, repo, number).await
        }
        GithubOp::PullsAssigneesRemove => {
            let number = need(req.pull_number, "pull_number")?;
            let assignees = need(req.assignees.as_ref(), "assignees")?;
            api.expect_ok(
                Method::DELETE,
                &format!("/repos/{repo}/issues/{number}/assignees"),
                Some(&json!({ "assignees": assignees })),
            )
            .await?;
            read_back_pull(api, repo, number).await
        }
        GithubOp::PullsLabelsAdd => {
            let number = need(req.pull_number, "pull_number")?;
            let labels = need(req.labels.as_ref(), "labels")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/issues/{number}/labels"),
                Some(&json!({ "labels": labels })),
            )
            .await?;
            read_back_pull(api, repo, number).await
        }
        GithubOp::PullsLabelsRemove => {
            let number = need(req.pull_number, "pull_number")?;
            let labels = need(req.labels.as_ref(), "labels")?;
            for label in labels {
                let path = format!(
                    "/repos/{repo}/issues/{number}/labels/{}",
                    encode_segment(label)
                );
                api.expect_ok(Method::DELETE, &path, None).await?;
            }
            read_back_pull(api, repo, number).await
        }
        GithubOp::PullsConvertDraft => {
            let number = need(req.pull_number, "pull_number")?;
            set_pull_draft_state(api, repo, number, true).await
        }
        GithubOp::PullsAutoMergeEnable => {
            let number = need(req.pull_number, "pull_number")?;
            let pull_id = fetch_pull_node_id(api, repo, number).await?;
            let merge_method = req.merge_method.map(MergeMethod::as_graphql);
            api.graphql(
                ENABLE_AUTO_MERGE_MUTATION,
                json!({ "pullRequestId": pull_id, "mergeMethod": merge_method }),
            )
            .await?;
            let state = read_merge_control_state(api, repo, number).await?;
            Ok(merge_control_response(
                repo,
                number,
                "auto_merge_enabled",
                &state,
            ))
        }
        GithubOp::PullsAutoMergeDisable => {
            let number = need(req.pull_number, "pull_number")?;
            let pull_id = fetch_pull_node_id(api, repo, number).await?;
            api.graphql(
                DISABLE_AUTO_MERGE_MUTATION,
                json!({ "pullRequestId": pull_id }),
            )
            .await?;
            let state = read_merge_control_state(api, repo, number).await?;
            Ok(merge_control_response(
                repo,
                number,
                "auto_merge_disabled",
                &state,
            ))
        }
        GithubOp::PullsMergeQueueEnqueue => {
            let number = need(req.pull_number, "pull_number")?;
            let pull_id = fetch_pull_node_id(api, repo, number).await?;
            api.graphql(ENQUEUE_PULL_MUTATION, json!({ "pullRequestId": pull_id }))
                .await?;
            let state = read_merge_control_state(api, repo, number).await?;
            Ok(merge_control_response(
                repo,
                number,
                "merge_queue_enqueued",
                &state,
            ))
        }
        GithubOp::PullsMergeQueueDequeue => {
            let number = need(req.pull_number, "pull_number")?;
            let pull_id = fetch_pull_node_id(api, repo, number).await?;
            api.graphql(DEQUEUE_PULL_MUTATION, json!({ "id": pull_id }))
                .await?;
            let state = read_merge_control_state(api, repo, number).await?;
            Ok(merge_control_response(
                repo,
                number,
                "merge_queue_dequeued",
                &state,
            ))
        }
        GithubOp::PullsMergeState => {
            let number = need(req.pull_number, "pull_number")?;
            let pull = read_back_pull(api, repo, number).await?;
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "state": pull.get("state").cloned().unwrap_or(Value::Null),
                "draft": pull.get("draft").cloned().unwrap_or(Value::Null),
                "merged": pull.get("merged").cloned().unwrap_or(Value::Null),
                "merged_at": pull.get("merged_at").cloned().unwrap_or(Value::Null),
                "mergeable": pull.get("mergeable").cloned().unwrap_or(Value::Null),
                "mergeable_state": pull.get("mergeable_state").cloned().unwrap_or(Value::Null),
                "merge_commit_sha": pull.get("merge_commit_sha").cloned().unwrap_or(Value::Null),
                "auto_merge": pull.get("auto_merge").cloned().unwrap_or(Value::Null),
                "head_ref": pull.pointer("/head/ref").cloned().unwrap_or(Value::Null),
                "head_sha": pull.pointer("/head/sha").cloned().unwrap_or(Value::Null),
                "base_ref": pull.pointer("/base/ref").cloned().unwrap_or(Value::Null),
                "base_sha": pull.pointer("/base/sha").cloned().unwrap_or(Value::Null),
            }))
        }
        GithubOp::PullsUpdateBranch => {
            let number = need(req.pull_number, "pull_number")?;
            let body = req
                .expected_head_sha
                .as_ref()
                .map(|sha| json!({ "expected_head_sha": sha }));
            let path = format!("/repos/{repo}/pulls/{number}/update-branch");
            let response = api.call(Method::PUT, &path, body.as_ref()).await?;
            let status = response.status;
            if !status.is_success() && status != StatusCode::UNPROCESSABLE_ENTITY {
                return Err(map_failure(&response, &path));
            }
            let pull = read_back_pull(api, repo, number).await?;
            let github = response.body;
            let message = github
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let text = github.to_string().to_ascii_lowercase();
            let conflict = status == StatusCode::UNPROCESSABLE_ENTITY
                && (text.contains("conflict")
                    || text.contains("cannot_update")
                    || text.contains("cannot update"));
            Ok(json!({
                "repo": repo,
                "pull_number": number,
                "updated": status.is_success(),
                "conflict": conflict,
                "message": message,
                "head_sha": pull.pointer("/head/sha").cloned().unwrap_or(Value::Null),
                "head_ref": pull.pointer("/head/ref").cloned().unwrap_or(Value::Null),
                "state": pull.get("state").cloned().unwrap_or(Value::Null),
                "merged": pull.get("merged").cloned().unwrap_or(Value::Null),
                "github": github,
            }))
        }
        GithubOp::PullsClose | GithubOp::PullsReopen => {
            let number = need(req.pull_number, "pull_number")?;
            let state = if req.op == GithubOp::PullsClose {
                "closed"
            } else {
                "open"
            };
            api.expect_ok(
                Method::PATCH,
                &format!("/repos/{repo}/pulls/{number}"),
                Some(&json!({ "state": state })),
            )
            .await
        }
        _ => Err(unexpected_op(req.op)),
    }
}

fn project_annotations(items: &[Value], run_id: u64, run_name: Option<&str>) -> (Vec<Value>, bool) {
    let mut truncated = items.len() > MAX_ANNOTATIONS;
    let mut annotations = Vec::with_capacity(items.len().min(MAX_ANNOTATIONS));
    for item in items.iter().take(MAX_ANNOTATIONS) {
        let (message, message_clipped) = clip_text(
            item.get("message")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            MAX_BODY_BYTES,
        );
        let (title, title_clipped) = clip_text(
            item.get("title")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            MAX_TITLE_BYTES,
        );
        let (raw_details, details_clipped) = clip_text(
            item.get("raw_details")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            MAX_BODY_BYTES,
        );
        if message_clipped || title_clipped || details_clipped {
            truncated = true;
        }
        annotations.push(json!({
            "check_run_id": run_id,
            "check_run_name": run_name,
            "path": item.get("path").cloned().unwrap_or(Value::Null),
            "start_line": item.get("start_line").cloned().unwrap_or(Value::Null),
            "end_line": item.get("end_line").cloned().unwrap_or(Value::Null),
            "start_column": item.get("start_column").cloned().unwrap_or(Value::Null),
            "end_column": item.get("end_column").cloned().unwrap_or(Value::Null),
            "annotation_level": item.get("annotation_level").cloned().unwrap_or(Value::Null),
            "message": message,
            "title": title,
            "raw_details": raw_details,
            "blob_href": item.get("blob_href").cloned().unwrap_or(Value::Null),
        }));
    }
    (annotations, truncated)
}

fn project_job(job: &Value) -> (Value, bool) {
    let mut truncated = false;
    let mut steps = Vec::new();
    if let Some(items) = job.get("steps").and_then(Value::as_array) {
        if items.len() > MAX_JOB_STEPS {
            truncated = true;
        }
        for step in items.iter().take(MAX_JOB_STEPS) {
            steps.push(json!({
                "number": step.get("number").cloned().unwrap_or(Value::Null),
                "name": step.get("name").cloned().unwrap_or(Value::Null),
                "status": step.get("status").cloned().unwrap_or(Value::Null),
                "conclusion": step.get("conclusion").cloned().unwrap_or(Value::Null),
                "started_at": step.get("started_at").cloned().unwrap_or(Value::Null),
                "completed_at": step.get("completed_at").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    (
        json!({
            "id": job.get("id").cloned().unwrap_or(Value::Null),
            "name": job.get("name").cloned().unwrap_or(Value::Null),
            "status": job.get("status").cloned().unwrap_or(Value::Null),
            "conclusion": job.get("conclusion").cloned().unwrap_or(Value::Null),
            "started_at": job.get("started_at").cloned().unwrap_or(Value::Null),
            "completed_at": job.get("completed_at").cloned().unwrap_or(Value::Null),
            "html_url": job.get("html_url").cloned().unwrap_or(Value::Null),
            "steps": steps,
        }),
        truncated,
    )
}

fn project_artifact(artifact: &Value) -> Value {
    json!({
        "id": artifact.get("id").cloned().unwrap_or(Value::Null),
        "name": artifact.get("name").cloned().unwrap_or(Value::Null),
        "size_in_bytes": artifact.get("size_in_bytes").cloned().unwrap_or(Value::Null),
        "expired": artifact.get("expired").cloned().unwrap_or(Value::Null),
        "created_at": artifact.get("created_at").cloned().unwrap_or(Value::Null),
        "expires_at": artifact.get("expires_at").cloned().unwrap_or(Value::Null),
        "updated_at": artifact.get("updated_at").cloned().unwrap_or(Value::Null),
        "archive_download_url": artifact
            .get("archive_download_url")
            .cloned()
            .unwrap_or(Value::Null),
    })
}

/// Read check-run annotations across every page up to `limit` items. `truncated` is true when
/// GitHub holds more annotations than returned (including a page-budget clip).
async fn fetch_annotations_bounded(
    api: &Api<'_>,
    repo: &str,
    check_run_id: u64,
    limit: usize,
) -> Result<(Vec<Value>, bool), AppError> {
    let per_page = MAX_PER_PAGE;
    let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
    let mut items: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut page = 1u32;
    loop {
        let path = format!(
            "/repos/{repo}/check-runs/{check_run_id}/annotations?per_page={per_page}&page={page}"
        );
        let raw = api.expect_ok(Method::GET, &path, None).await?;
        let batch: &[Value] = raw.as_array().map_or(&[], Vec::as_slice);
        let count = batch.len();
        let remaining = limit.saturating_sub(items.len());
        if count > remaining {
            items.extend_from_slice(&batch[..remaining]);
            truncated = true;
            break;
        }
        items.extend_from_slice(batch);
        if count < per_page_usize {
            break;
        }
        if items.len() >= limit {
            let probe_path = format!(
                "/repos/{repo}/check-runs/{check_run_id}/annotations?per_page={per_page}&page={}",
                page.saturating_add(1)
            );
            let probe = api.expect_ok(Method::GET, &probe_path, None).await?;
            truncated = probe.as_array().is_some_and(|items| !items.is_empty());
            break;
        }
        if page >= MAX_PAGE {
            truncated = true;
            break;
        }
        page = page.saturating_add(1);
    }
    Ok((items, truncated))
}

#[allow(clippy::too_many_lines)] // reason: four flat CI-detail read operations over the same API.
async fn actions_details_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::ChecksAnnotationsList => {
            if let Some(check_run_id) = req.check_run_id {
                let (raw_items, mut truncated) =
                    fetch_annotations_bounded(api, repo, check_run_id, MAX_ANNOTATIONS).await?;
                let total = raw_items.len();
                let (annotations, projected_truncated) =
                    project_annotations(&raw_items, check_run_id, None);
                truncated = truncated || projected_truncated;
                Ok(json!({
                    "repo": repo,
                    "check_run_id": check_run_id,
                    "sha": Value::Null,
                    "annotations": annotations,
                    "total": total,
                    "truncated": truncated,
                }))
            } else {
                let sha = need(req.sha.as_deref(), "sha")?;
                let per_page = MAX_PER_PAGE;
                let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
                let mut runs: Vec<Value> = Vec::new();
                let mut page = 1u32;
                let mut truncated = false;
                loop {
                    let path = format!(
                        "/repos/{repo}/commits/{}/check-runs?per_page={per_page}&page={page}",
                        encode_path(sha)
                    );
                    let body = api.expect_ok(Method::GET, &path, None).await?;
                    let batch = body["check_runs"].as_array().cloned().unwrap_or_default();
                    let count = batch.len();
                    runs.extend(batch);
                    let complete = count < per_page_usize
                        || body["total_count"].as_u64().is_some_and(|total| {
                            u64::try_from(runs.len()).unwrap_or(u64::MAX) >= total
                        });
                    if complete {
                        break;
                    }
                    if page >= MAX_CHECK_RUN_PAGES {
                        truncated = true;
                        break;
                    }
                    page = page.saturating_add(1);
                }
                let check_runs_total = runs.len();
                let mut annotations: Vec<Value> = Vec::new();
                if runs.len() > MAX_ANNOTATION_CHECK_RUNS {
                    truncated = true;
                }
                for run in runs.iter().take(MAX_ANNOTATION_CHECK_RUNS) {
                    let Some(run_id) = run.get("id").and_then(Value::as_u64) else {
                        continue;
                    };
                    let run_name = run.get("name").and_then(Value::as_str);
                    let remaining = MAX_ANNOTATIONS.saturating_sub(annotations.len());
                    if remaining == 0 {
                        truncated = true;
                        break;
                    }
                    let (raw_items, run_truncated) =
                        fetch_annotations_bounded(api, repo, run_id, remaining).await?;
                    if run_truncated {
                        truncated = true;
                    }
                    let (mut projected, clipped) =
                        project_annotations(&raw_items, run_id, run_name);
                    if clipped {
                        truncated = true;
                    }
                    annotations.append(&mut projected);
                }
                Ok(json!({
                    "repo": repo,
                    "check_run_id": Value::Null,
                    "sha": sha,
                    "check_runs_total": check_runs_total,
                    "annotations": annotations,
                    "truncated": truncated,
                }))
            }
        }
        GithubOp::ActionsRunsJobsGet => {
            let run_id = need(req.run_id, "run_id")?;
            run_jobs_document(api, repo, run_id).await
        }
        GithubOp::ActionsArtifactsList => {
            let per_page = req.per_page.unwrap_or(MAX_PER_PAGE);
            let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
            let start_page = req.page.unwrap_or(1);
            let mut page = start_page;
            let mut raw_items: Vec<Value> = Vec::new();
            let mut github_total: Option<u64> = None;
            let mut truncated = false;
            loop {
                let base_path = match req.run_id {
                    Some(run_id) => format!("/repos/{repo}/actions/runs/{run_id}/artifacts"),
                    None => format!("/repos/{repo}/actions/artifacts"),
                };
                let path = format!("{base_path}?per_page={per_page}&page={page}");
                let body = api.expect_ok(Method::GET, &path, None).await?;
                if let Some(value) = body.get("total_count").and_then(Value::as_u64) {
                    github_total = Some(value);
                }
                let batch = body["artifacts"].as_array().cloned().unwrap_or_default();
                let count = batch.len();
                let remaining = MAX_ARTIFACTS.saturating_sub(raw_items.len());
                if count > remaining {
                    raw_items.extend(batch.into_iter().take(remaining));
                    truncated = true;
                    break;
                }
                raw_items.extend(batch);
                if count < per_page_usize {
                    break;
                }
                if raw_items.len() >= MAX_ARTIFACTS {
                    if github_total.is_none() {
                        truncated = true;
                    }
                    break;
                }
                if page >= MAX_PAGE {
                    truncated = true;
                    break;
                }
                page = page.saturating_add(1);
            }
            let skipped = u64::from(start_page.saturating_sub(1)) * u64::from(per_page);
            let collected = u64::try_from(raw_items.len()).unwrap_or(u64::MAX);
            let total = github_total.unwrap_or_else(|| skipped.saturating_add(collected));
            if collected < total.saturating_sub(skipped) {
                truncated = true;
            }
            let artifacts: Vec<Value> = raw_items.iter().map(project_artifact).collect();
            Ok(json!({
                "repo": repo,
                "run_id": req.run_id,
                "page": start_page,
                "per_page": per_page,
                "artifacts": artifacts,
                "total_count": total,
                "truncated": truncated,
            }))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

fn project_ruleset_summary(ruleset: &Value) -> Value {
    json!({
        "id": ruleset.get("id").cloned().unwrap_or(Value::Null),
        "name": ruleset.get("name").cloned().unwrap_or(Value::Null),
        "target": ruleset.get("target").cloned().unwrap_or(Value::Null),
        "source_type": ruleset.get("source_type").cloned().unwrap_or(Value::Null),
        "source": ruleset.get("source").cloned().unwrap_or(Value::Null),
        "enforcement": ruleset.get("enforcement").cloned().unwrap_or(Value::Null),
        "created_at": ruleset.get("created_at").cloned().unwrap_or(Value::Null),
        "updated_at": ruleset.get("updated_at").cloned().unwrap_or(Value::Null),
    })
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing.as_str() == value) {
        values.push(value.to_owned());
    }
}

fn repo_allowed_merge_methods(meta: &Value) -> Vec<String> {
    let mut methods = Vec::new();
    for (key, method) in [
        ("allow_merge_commit", "merge"),
        ("allow_squash_merge", "squash"),
        ("allow_rebase_merge", "rebase"),
    ] {
        if meta.get(key).and_then(Value::as_bool).unwrap_or(true) {
            methods.push(method.to_owned());
        }
    }
    methods
}

fn summarize_ruleset(ruleset: &Value, meta: &Value) -> Value {
    let mut required_checks: Vec<String> = Vec::new();
    let mut required_approvals: Option<u64> = None;
    let mut allowed_merge_methods: Option<Vec<String>> = None;
    if let Some(rules) = ruleset.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let kind = rule.get("type").and_then(Value::as_str).unwrap_or_default();
            let parameters = rule.get("parameters");
            match kind {
                "required_status_checks" => {
                    if let Some(checks) = parameters
                        .and_then(|params| params.get("required_status_checks"))
                        .and_then(Value::as_array)
                    {
                        for check in checks {
                            if let Some(context) = check.get("context").and_then(Value::as_str) {
                                push_unique(&mut required_checks, context);
                            }
                        }
                    }
                }
                "pull_request" => {
                    if let Some(count) = parameters
                        .and_then(|params| params.get("required_approving_review_count"))
                        .and_then(Value::as_u64)
                    {
                        required_approvals =
                            Some(required_approvals.map_or(count, |prev| prev.max(count)));
                    }
                    if let Some(methods) = parameters
                        .and_then(|params| params.get("allowed_merge_methods"))
                        .and_then(Value::as_array)
                    {
                        let list: Vec<String> = methods
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        if !list.is_empty() {
                            allowed_merge_methods = Some(list);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    json!({
        "ruleset": project_ruleset_summary(ruleset),
        "required_checks": required_checks,
        "required_approvals": required_approvals,
        "allowed_merge_methods": allowed_merge_methods
            .unwrap_or_else(|| repo_allowed_merge_methods(meta)),
        "auto_merge_enabled": meta
            .get("allow_auto_merge")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn project_release(release: &Value) -> (Value, bool) {
    let raw = release
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (body, truncated) = clip_text(raw, MAX_RELEASE_BODY_BYTES);
    (
        json!({
            "id": release.get("id").cloned().unwrap_or(Value::Null),
            "tag_name": release.get("tag_name").cloned().unwrap_or(Value::Null),
            "name": release.get("name").cloned().unwrap_or(Value::Null),
            "draft": release.get("draft").cloned().unwrap_or(Value::Null),
            "prerelease": release.get("prerelease").cloned().unwrap_or(Value::Null),
            "created_at": release.get("created_at").cloned().unwrap_or(Value::Null),
            "published_at": release.get("published_at").cloned().unwrap_or(Value::Null),
            "html_url": release.get("html_url").cloned().unwrap_or(Value::Null),
            "author": release
                .pointer("/author/login")
                .cloned()
                .unwrap_or(Value::Null),
            "body": body,
        }),
        truncated,
    )
}

#[allow(clippy::too_many_lines)] // reason: seven flat release/tag/rules read and write operations.
async fn releases_rules_group(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    match req.op {
        GithubOp::TagsList => {
            let per_page = req.per_page.unwrap_or(MAX_PER_PAGE);
            let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
            let start_page = req.page.unwrap_or(1);
            let mut page = start_page;
            let mut raw_items: Vec<Value> = Vec::new();
            let mut truncated = false;
            loop {
                let path = format!("/repos/{repo}/tags?per_page={per_page}&page={page}");
                let body = api.expect_ok(Method::GET, &path, None).await?;
                let batch: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
                let count = batch.len();
                let remaining = MAX_TAGS.saturating_sub(raw_items.len());
                if count > remaining {
                    raw_items.extend_from_slice(&batch[..remaining]);
                    truncated = true;
                    break;
                }
                raw_items.extend_from_slice(batch);
                if count < per_page_usize {
                    break;
                }
                if raw_items.len() >= MAX_TAGS {
                    let probe_path = format!(
                        "/repos/{repo}/tags?per_page={per_page}&page={}",
                        page.saturating_add(1)
                    );
                    let probe = api.expect_ok(Method::GET, &probe_path, None).await?;
                    truncated = probe.as_array().is_some_and(|items| !items.is_empty());
                    break;
                }
                if page >= MAX_PAGE {
                    truncated = true;
                    break;
                }
                page = page.saturating_add(1);
            }
            let tags: Vec<Value> = raw_items
                .iter()
                .map(|tag| {
                    json!({
                        "name": tag.get("name").cloned().unwrap_or(Value::Null),
                        "sha": tag.pointer("/commit/sha").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            Ok(json!({
                "repo": repo,
                "tags": tags,
                "total": tags.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::TagsCreate => {
            let tag = need(req.tag.as_deref(), "tag")?;
            let sha = need(req.sha.as_deref(), "sha")?;
            api.expect_ok(
                Method::POST,
                &format!("/repos/{repo}/git/refs"),
                Some(&json!({
                    "ref": format!("refs/tags/{tag}"),
                    "sha": sha,
                })),
            )
            .await?;
            let read_path = format!("/repos/{repo}/git/ref/tags/{}", encode_path(tag));
            let reference = api.expect_ok(Method::GET, &read_path, None).await?;
            Ok(json!({
                "repo": repo,
                "tag": tag,
                "created": true,
                "ref": reference
                    .get("ref")
                    .cloned()
                    .unwrap_or_else(|| json!(format!("refs/tags/{tag}"))),
                "sha": reference.pointer("/object/sha").cloned().unwrap_or(Value::Null),
                "object": reference.get("object").cloned().unwrap_or(Value::Null),
            }))
        }
        GithubOp::ReleasesList => {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            push_paging(&mut pairs, req);
            let path = format!("/repos/{repo}/releases{}", query_string(&pairs));
            let body = api.expect_ok(Method::GET, &path, None).await?;
            let items: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
            let mut truncated = items.len() > MAX_RELEASES;
            let mut releases = Vec::with_capacity(items.len().min(MAX_RELEASES));
            for item in items.iter().take(MAX_RELEASES) {
                let (projected, clipped) = project_release(item);
                if clipped {
                    truncated = true;
                }
                releases.push(projected);
            }
            Ok(json!({
                "repo": repo,
                "releases": releases,
                "total": items.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::ReleasesCreate => {
            let tag = need(req.tag.as_deref(), "tag")?;
            let mut body = Map::new();
            body.insert("tag_name".to_owned(), json!(tag));
            if let Some(name) = &req.title {
                body.insert("name".to_owned(), json!(name));
            }
            if let Some(text) = &req.body {
                body.insert("body".to_owned(), json!(text));
            }
            if let Some(draft) = req.draft {
                body.insert("draft".to_owned(), json!(draft));
            }
            if let Some(prerelease) = req.prerelease {
                body.insert("prerelease".to_owned(), json!(prerelease));
            }
            if let Some(target) = &req.target_commitish {
                body.insert("target_commitish".to_owned(), json!(target));
            }
            let created = api
                .expect_ok(
                    Method::POST,
                    &format!("/repos/{repo}/releases"),
                    Some(&Value::Object(body)),
                )
                .await?;
            let release_id = created.get("id").and_then(Value::as_u64).ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub returned no release id".to_owned(),
                )
            })?;
            let read_back = api
                .expect_ok(
                    Method::GET,
                    &format!("/repos/{repo}/releases/{release_id}"),
                    None,
                )
                .await?;
            let (projected, body_truncated) = project_release(&read_back);
            let mut response = projected;
            if let Some(object) = response.as_object_mut() {
                object.insert("repo".to_owned(), json!(repo));
                object.insert("created".to_owned(), json!(true));
                object.insert("body_truncated".to_owned(), json!(body_truncated));
            }
            Ok(response)
        }
        GithubOp::RulesetsList => {
            let per_page = req.per_page.unwrap_or(MAX_PER_PAGE);
            let per_page_usize = usize::try_from(per_page).unwrap_or(usize::MAX);
            let start_page = req.page.unwrap_or(1);
            let mut page = start_page;
            let mut raw_items: Vec<Value> = Vec::new();
            let mut truncated = false;
            loop {
                let path = format!("/repos/{repo}/rulesets?per_page={per_page}&page={page}");
                let body = api.expect_ok(Method::GET, &path, None).await?;
                let batch: &[Value] = body.as_array().map_or(&[], Vec::as_slice);
                let count = batch.len();
                let remaining = MAX_RULESETS.saturating_sub(raw_items.len());
                if count > remaining {
                    raw_items.extend_from_slice(&batch[..remaining]);
                    truncated = true;
                    break;
                }
                raw_items.extend_from_slice(batch);
                if count < per_page_usize {
                    break;
                }
                if raw_items.len() >= MAX_RULESETS {
                    let probe_path = format!(
                        "/repos/{repo}/rulesets?per_page={per_page}&page={}",
                        page.saturating_add(1)
                    );
                    let probe = api.expect_ok(Method::GET, &probe_path, None).await?;
                    truncated = probe.as_array().is_some_and(|items| !items.is_empty());
                    break;
                }
                if page >= MAX_PAGE {
                    truncated = true;
                    break;
                }
                page = page.saturating_add(1);
            }
            let rulesets: Vec<Value> = raw_items.iter().map(project_ruleset_summary).collect();
            Ok(json!({
                "repo": repo,
                "rulesets": rulesets,
                "total": rulesets.len(),
                "truncated": truncated,
            }))
        }
        GithubOp::RulesetsGet => {
            let ruleset_id = need(req.ruleset_id, "ruleset_id")?;
            let ruleset = api
                .expect_ok(
                    Method::GET,
                    &format!("/repos/{repo}/rulesets/{ruleset_id}"),
                    None,
                )
                .await?;
            let meta = api
                .expect_ok(Method::GET, &format!("/repos/{repo}"), None)
                .await?;
            let mut summary = summarize_ruleset(&ruleset, &meta);
            if let Some(object) = summary.as_object_mut() {
                object.insert("repo".to_owned(), json!(repo));
            }
            Ok(summary)
        }
        GithubOp::BranchProtectionGet => {
            let branch = normalize_branch(need(req.branch.as_deref(), "branch")?);
            if branch.is_empty() {
                return Err(bad("branch is empty after normalization".to_owned()));
            }
            let protection = api
                .expect_ok(
                    Method::GET,
                    &format!("/repos/{repo}/branches/{}/protection", encode_path(&branch)),
                    None,
                )
                .await?;
            let meta = api
                .expect_ok(Method::GET, &format!("/repos/{repo}"), None)
                .await?;
            let mut required_checks: Vec<String> = Vec::new();
            if let Some(status_checks) = protection
                .get("required_status_checks")
                .and_then(Value::as_object)
            {
                if let Some(contexts) = status_checks.get("contexts").and_then(Value::as_array) {
                    for context in contexts {
                        if let Some(text) = context.as_str() {
                            push_unique(&mut required_checks, text);
                        }
                    }
                }
                if let Some(checks) = status_checks.get("checks").and_then(Value::as_array) {
                    for check in checks {
                        if let Some(text) = check.get("context").and_then(Value::as_str) {
                            push_unique(&mut required_checks, text);
                        }
                    }
                }
            }
            let required_approvals = protection
                .pointer("/required_pull_request_reviews/required_approving_review_count")
                .and_then(Value::as_u64);
            let enforce_admins = protection
                .pointer("/enforce_admins/enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let required_linear_history = protection
                .pointer("/required_linear_history/enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(json!({
                "repo": repo,
                "branch": branch,
                "protected": true,
                "required_checks": required_checks,
                "required_approvals": required_approvals,
                "allowed_merge_methods": repo_allowed_merge_methods(&meta),
                "auto_merge_enabled": meta
                    .get("allow_auto_merge")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                "enforce_admins": enforce_admins,
                "required_linear_history": required_linear_history,
            }))
        }
        _ => Err(unexpected_op(req.op)),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CI snapshot used by the worker-side `ci_wait` job
// ─────────────────────────────────────────────────────────────────────────────

/// Fetch one bounded CI snapshot for a pull request or commit: check runs, combined status and
/// Actions runs for the resolved head sha. Read-only against the source allowlist.
///
/// # Errors
///
/// `github_permission_denied` (403) when the repository is not on the source allowlist,
/// `github_not_configured` (503) without the App, `github_not_found` (404), `bad_request` for
/// both/neither `pr`/`commit`, and `github_api_error` on upstream failures.
#[allow(clippy::too_many_lines)] // reason: one bounded snapshot over three GitHub read endpoints.
pub(crate) async fn ci_snapshot(
    github_app: Option<&GitHubApp>,
    lists: &GithubAllowlists<'_>,
    repo: &str,
    pr: Option<u32>,
    commit: Option<&str>,
) -> Result<Value, AppError> {
    validate_repo(repo)?;
    if pr.is_some() == commit.is_some() {
        return Err(bad(
            "ci_snapshot requires exactly one of pr or commit".to_owned()
        ));
    }
    authorize(repo, GithubOp::CommitsChecks, lists)?;
    let app = github_app.ok_or_else(|| {
        AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_not_configured",
            "the GitHub App is not configured, so CI state cannot be read".to_owned(),
        )
    })?;
    let (token, api_base) = app.token_and_api_for(repo).await.map_err(|err| {
        AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("the GitHub App installation token could not be obtained: {err}"),
        )
    })?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("could not build the GitHub client: {err}"),
            )
        })?;
    let api = Api {
        client: &client,
        base: &api_base,
        token: &token,
    };
    let mut pull_info: Option<Value> = None;
    let head_sha = if let Some(number) = pr {
        let pull = api
            .expect_ok(Method::GET, &format!("/repos/{repo}/pulls/{number}"), None)
            .await?;
        let sha = pull["head"]["sha"]
            .as_str()
            .filter(|sha| !sha.is_empty())
            .ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    format!("GitHub returned no head sha for pull request #{number}"),
                )
            })?
            .to_owned();
        pull_info = Some(json!({
            "number": pull.get("number").cloned().unwrap_or(json!(number)),
            "state": pull.get("state").cloned().unwrap_or(Value::Null),
            "draft": pull.get("draft").cloned().unwrap_or(Value::Null),
            "merged": pull.get("merged").cloned().unwrap_or(Value::Null),
            "mergeable": pull.get("mergeable").cloned().unwrap_or(Value::Null),
            "title": pull.get("title").cloned().unwrap_or(Value::Null),
            "head_ref": pull["head"]["ref"].clone(),
            "base_ref": pull["base"]["ref"].clone(),
        }));
        sha
    } else {
        let sha = commit.unwrap_or_default().trim();
        validate_ref("commit", sha, false)?;
        sha.to_owned()
    };

    let (check_runs, combined) = fetch_checks(&api, repo, &head_sha).await?;
    let check_summary = evaluate_checks(&check_runs, &combined, None, &[]);
    let projected_checks: Vec<Value> = check_runs.iter().take(MAX_CI_RUNS).map(check_row).collect();

    let pairs: Vec<(&str, String)> = vec![
        ("head_sha", head_sha.clone()),
        ("per_page", "100".to_owned()),
        ("page", "1".to_owned()),
    ];
    let runs_path = format!("/repos/{repo}/actions/runs{}", query_string(&pairs));
    let runs_doc = api.expect_ok(Method::GET, &runs_path, None).await?;
    let raw_runs = array_field(&runs_doc, "runs");
    let mut runs: Vec<Value> = Vec::with_capacity(raw_runs.len().min(MAX_CI_RUNS));
    for run in raw_runs {
        let run_sha = run
            .get("head_sha")
            .and_then(Value::as_str)
            .unwrap_or(&head_sha);
        if !run_sha.eq_ignore_ascii_case(&head_sha) {
            continue;
        }
        if runs.len() >= MAX_CI_RUNS {
            break;
        }
        runs.push(json!({
            "id": run.get("id").cloned().unwrap_or(Value::Null),
            "name": run.get("name").cloned().unwrap_or(Value::Null),
            "workflow_id": run.get("workflow_id").cloned().unwrap_or(Value::Null),
            "run_number": run.get("run_number").cloned().unwrap_or(Value::Null),
            "event": run.get("event").cloned().unwrap_or(Value::Null),
            "status": run.get("status").cloned().unwrap_or(Value::Null),
            "conclusion": run.get("conclusion").cloned().unwrap_or(Value::Null),
            "head_sha": run.get("head_sha").cloned().unwrap_or(Value::Null),
            "html_url": run.get("html_url").cloned().unwrap_or(Value::Null),
            "created_at": run.get("created_at").cloned().unwrap_or(Value::Null),
            "updated_at": run.get("updated_at").cloned().unwrap_or(Value::Null),
        }));
    }
    let actions_total = runs_doc
        .get("total_count")
        .cloned()
        .unwrap_or_else(|| json!(raw_runs.len()));
    Ok(json!({
        "repo": repo,
        "pr": pr,
        "commit": commit,
        "head_sha": head_sha,
        "pull_request": pull_info,
        "checks": check_summary,
        "check_runs": projected_checks,
        "combined_status": {
            "state": combined.get("state").cloned().unwrap_or(Value::Null),
            "statuses_total": combined
                .get("statuses")
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            "successes": combined
                .get("statuses")
                .and_then(Value::as_array)
                .map_or(0, |items| items
                    .iter()
                    .filter(|item| item.get("state").and_then(Value::as_str) == Some("success"))
                    .count()),
        },
        "actions_runs": runs,
        "actions_total_count": actions_total,
    }))
}

/// Bounded jobs document with steps for one Actions run (`actions_runs_jobs_get` and `ci_wait`).
async fn run_jobs_document(api: &Api<'_>, repo: &str, run_id: u64) -> Result<Value, AppError> {
    let mut jobs: Vec<Value> = Vec::new();
    let mut total = 0u64;
    let mut page = 1u32;
    let mut truncated = false;
    let page_size = usize::try_from(MAX_PER_PAGE).unwrap_or(usize::MAX);
    loop {
        let path = format!("/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100&page={page}");
        let body = api.expect_ok(Method::GET, &path, None).await?;
        if let Some(count) = body.get("total_count").and_then(Value::as_u64) {
            total = count;
        }
        let items = body["jobs"].as_array().cloned().unwrap_or_default();
        let remaining = MAX_ACTION_JOBS.saturating_sub(jobs.len());
        for item in items.iter().take(remaining) {
            let (projected, steps_truncated) = project_job(item);
            if steps_truncated {
                truncated = true;
            }
            jobs.push(projected);
        }
        if items.len() > remaining {
            truncated = true;
            break;
        }
        if items.len() < page_size
            || u64::try_from(jobs.len()).unwrap_or(u64::MAX) >= total
            || page >= 10
        {
            break;
        }
        page += 1;
    }
    if total > u64::try_from(jobs.len()).unwrap_or(u64::MAX) {
        truncated = true;
    }
    Ok(json!({
        "repo": repo,
        "run_id": run_id,
        "jobs": jobs,
        "total_count": total,
        "truncated": truncated,
    }))
}

/// Bounded log-archive document for one Actions run (`actions_runs_logs` and `ci_wait`).
async fn run_logs_document(api: &Api<'_>, repo: &str, run_id: u64) -> Result<Value, AppError> {
    let path = format!("/repos/{repo}/actions/runs/{run_id}/logs");
    let (bytes, content_type) = api.download(&path).await?;
    Ok(json!({
        "repo": repo,
        "run_id": run_id,
        "encoding": "base64",
        "content_type": content_type,
        "bytes": bytes.len(),
        "content": base64_encode(&bytes),
    }))
}

/// Fetch one Actions run's bounded jobs/steps and bounded log archive for `ci_wait`'s
/// deterministic failure summary on a terminal failing verdict.
///
/// Read-only against the source allowlist. A failed jobs or logs read is reported in
/// `jobs_error`/`logs_error` rather than discarding the other document, so the caller can still
/// shape a partial summary.
///
/// # Errors
///
/// The same setup classes as [`ci_snapshot`]: invalid repo, permission denied, missing App and
/// installation-token or client failures.
pub(crate) async fn ci_run_failure_documents(
    github_app: Option<&GitHubApp>,
    lists: &GithubAllowlists<'_>,
    repo: &str,
    run_id: u64,
) -> Result<Value, AppError> {
    validate_repo(repo)?;
    authorize(repo, GithubOp::ActionsRunsLogs, lists)?;
    let app = github_app.ok_or_else(|| {
        AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_not_configured",
            "the GitHub App is not configured, so CI failure details cannot be read".to_owned(),
        )
    })?;
    let (token, api_base) = app.token_and_api_for(repo).await.map_err(|err| {
        AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("the GitHub App installation token could not be obtained: {err}"),
        )
    })?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("could not build the GitHub client: {err}"),
            )
        })?;
    let api = Api {
        client: &client,
        base: &api_base,
        token: &token,
    };
    let (jobs, jobs_error) = match run_jobs_document(&api, repo, run_id).await {
        Ok(document) => (document, None),
        Err(error) => (
            json!({"repo": repo, "run_id": run_id, "jobs": [], "total_count": 0, "truncated": true}),
            Some(error.to_string()),
        ),
    };
    let (logs, logs_error) = match run_logs_document(&api, repo, run_id).await {
        Ok(document) => (document, None),
        Err(error) => (Value::Null, Some(error.to_string())),
    };
    Ok(json!({
        "repo": repo,
        "run_id": run_id,
        "jobs": jobs,
        "logs": logs,
        "jobs_error": jobs_error,
        "logs_error": logs_error,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Pure helpers: checks verdict, URLs, validation
// ─────────────────────────────────────────────────────────────────────────────

/// Compute the three-valued verdict for a pull request's head commit.
///
/// `passed` requires at least one successful check (or legacy status), every check completed, no
/// failing conclusion and no pending combined status; `pending` is returned whenever nothing has
/// run yet or work is still in flight. A required check name must have a latest run concluding
/// `success`; missing or running is `pending`, any other conclusion is `failed`.
#[must_use]
#[allow(clippy::similar_names, clippy::too_many_lines)] // reason: one explicit aggregation, kept linear for auditability.
pub fn evaluate_checks(
    check_runs: &[Value],
    combined: &Value,
    expected_checks: Option<u32>,
    required_checks: &[String],
) -> Value {
    let mut completed = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut failed_names: Vec<String> = Vec::new();
    let mut latest: BTreeMap<String, (i64, String, Option<String>)> = BTreeMap::new();
    for run in check_runs {
        let name = run.get("name").and_then(Value::as_str).unwrap_or_default();
        let status = run
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let conclusion = run.get("conclusion").and_then(Value::as_str);
        if status == "completed" {
            completed += 1;
        }
        if conclusion == Some("success") {
            succeeded += 1;
        }
        if status == "completed"
            && conclusion.is_some_and(|value| FAILING_CONCLUSIONS.contains(&value))
        {
            failed += 1;
            if !failed_names
                .iter()
                .any(|existing| existing.as_str() == name)
            {
                failed_names.push(name.to_owned());
            }
        }
        let id = run.get("id").and_then(Value::as_i64).unwrap_or(0);
        let replace = latest
            .get(name)
            .is_none_or(|(previous, _, _)| id >= *previous);
        if replace {
            latest.insert(
                name.to_owned(),
                (id, status.to_owned(), conclusion.map(str::to_owned)),
            );
        }
    }

    let mut missing_required: Vec<String> = Vec::new();
    let mut running_required: Vec<String> = Vec::new();
    let mut unsatisfied_required: Vec<String> = Vec::new();
    let mut seen_required: BTreeSet<&str> = BTreeSet::new();
    for name in required_checks {
        if !seen_required.insert(name.as_str()) {
            continue;
        }
        match latest.get(name) {
            None => missing_required.push(name.clone()),
            Some((_, status, _)) if status.as_str() != "completed" => {
                running_required.push(name.clone());
            }
            Some((_, _, conclusion)) if conclusion.as_deref() != Some("success") => {
                unsatisfied_required.push(name.clone());
            }
            Some(_) => {}
        }
    }

    let status_state = combined.get("state").and_then(Value::as_str);
    let statuses = combined.get("statuses").and_then(Value::as_array);
    let status_count = statuses.map_or(0, Vec::len);
    let combined_successes = statuses.map_or(0, |items| {
        items
            .iter()
            .filter(|item| item.get("state").and_then(Value::as_str) == Some("success"))
            .count()
    });
    let failed_combined = matches!(status_state, Some("failure" | "error"));
    let pending_combined = status_state == Some("pending") && status_count > 0;
    let total = check_runs.len();
    let floor =
        expected_checks.map_or(1usize, |value| usize::try_from(value).unwrap_or(usize::MAX));
    let effective_succeeded = if total == 0 {
        combined_successes
    } else {
        succeeded
    };
    let pending = (total == 0 && combined_successes == 0)
        || (total > 0 && completed < total)
        || pending_combined
        || !missing_required.is_empty()
        || !running_required.is_empty()
        || effective_succeeded < floor;
    let verdict = if failed > 0 || !unsatisfied_required.is_empty() || failed_combined {
        "failed"
    } else if pending {
        "pending"
    } else {
        "passed"
    };

    json!({
        "verdict": verdict,
        "total": total,
        "completed": completed,
        "succeeded": succeeded,
        "failed": failed,
        "failed_names": failed_names,
        "missing_required": missing_required,
        "running_required": running_required,
        "unsatisfied_required": unsatisfied_required,
    })
}

/// Clip `text` to at most `max` bytes on a UTF-8 character boundary.
fn clip_text(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_owned(), false);
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

/// Shorten the `message` of one commit in an answer that is not about that commit alone, and mark
/// it with `message_truncated`.
pub(crate) fn shorten_message(commit: &mut Value) {
    let Some(message) = commit["message"].as_str() else {
        return;
    };
    let (short, truncated) = clip_text(message, MAX_COMMIT_SUMMARY_BYTES);
    if truncated {
        commit["message"] = json!(short);
        commit["message_truncated"] = json!(true);
    }
}

/// The named fields of a GitHub object; one GitHub did not send is null.
fn pick(item: &Value, fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .map(|field| ((*field).to_owned(), item[*field].clone()))
        .collect()
}

/// One row of `actions_runs_list`. GitHub's own row repeats the whole repository twice, the head
/// commit and every pull request of the head; `actions_runs_get` returns all of it for one run.
fn run_row(run: &Value) -> Value {
    let mut row = pick(
        run,
        &[
            "id",
            "name",
            "workflow_id",
            "run_number",
            "run_attempt",
            "event",
            "status",
            "conclusion",
            "head_sha",
            "head_branch",
            "html_url",
            "created_at",
            "run_started_at",
            "updated_at",
        ],
    );
    // GitHub fills the title with the first line of the commit message, however long.
    let (title, _) = clip_text(
        run["display_title"].as_str().unwrap_or_default(),
        MAX_COMMIT_SUMMARY_BYTES,
    );
    row.insert("display_title".to_owned(), json!(title));
    Value::Object(row)
}

/// One check run in a checks answer.
fn check_row(run: &Value) -> Value {
    let mut row = pick(
        run,
        &[
            "id",
            "name",
            "status",
            "conclusion",
            "started_at",
            "completed_at",
        ],
    );
    row.insert("url".to_owned(), run["html_url"].clone());
    Value::Object(row)
}

/// The combined commit status without the repository object GitHub adds to it.
fn status_rows(combined: &Value) -> Value {
    let statuses: Vec<Map<String, Value>> = array_field(combined, "statuses")
        .iter()
        .map(|status| pick(status, &["context", "state", "description", "target_url"]))
        .collect();
    json!({"state": combined["state"], "statuses": statuses})
}

/// Reduce the repository objects of one listed pull request to their names.
fn name_repositories(pull: &mut Value) {
    for side in ["/head/repo", "/base/repo"] {
        if let Some(repository) = pull.pointer_mut(side)
            && repository.is_object()
        {
            *repository = Value::Object(pick(repository, &["full_name"]));
        }
    }
}

/// Borrow a JSON array field, or an empty slice when the field is absent or not an array.
fn array_field<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Project one GitHub changed-file entry into a bounded file summary and consume its patch
/// budget. Returns the entry and whether its patch was clipped.
fn project_file(item: &Value, budget: &mut usize) -> (Value, bool) {
    let mut patch = Value::Null;
    let mut patch_truncated = false;
    if let Some(text) = item.get("patch").and_then(Value::as_str) {
        let cap = MAX_PATCH_BYTES.min(*budget);
        let (kept, clipped) = clip_text(text, cap);
        *budget = (*budget).saturating_sub(kept.len());
        patch_truncated = clipped;
        patch = Value::String(kept);
    }
    (
        json!({
            "filename": item.get("filename").cloned().unwrap_or(Value::Null),
            "status": item.get("status").cloned().unwrap_or(Value::Null),
            "additions": item.get("additions").cloned().unwrap_or(Value::Null),
            "deletions": item.get("deletions").cloned().unwrap_or(Value::Null),
            "changes": item.get("changes").cloned().unwrap_or(Value::Null),
            "previous_filename": item
                .get("previous_filename")
                .cloned()
                .unwrap_or(Value::Null),
            "patch": patch,
            "patch_truncated": patch_truncated,
        }),
        patch_truncated,
    )
}

/// Project a changed-file array: cap the list and per-file/total patch bytes.
/// Returns `(files, truncated, total_files_reported_by_github)`.
fn project_files(items: &[Value], max_files: usize) -> (Vec<Value>, bool, usize) {
    let total = items.len();
    let mut truncated = total > max_files;
    let mut budget = MAX_TOTAL_PATCH_BYTES;
    let mut files = Vec::with_capacity(total.min(max_files));
    for item in items.iter().take(max_files) {
        let (entry, patch_truncated) = project_file(item, &mut budget);
        if patch_truncated {
            truncated = true;
        }
        files.push(entry);
    }
    (files, truncated, total)
}

/// Project one GitHub commit entry into a bounded summary.
fn project_commit(item: &Value) -> Value {
    let raw_message = item
        .get("commit")
        .and_then(|commit| commit.get("message"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let author = item
        .get("commit")
        .and_then(|commit| commit.get("author"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut parents: Vec<Value> = Vec::new();
    if let Some(items) = item.get("parents").and_then(Value::as_array) {
        parents.extend(items.iter().filter_map(|parent| parent.get("sha").cloned()));
    }
    let mut commit = json!({
        "sha": item.get("sha").cloned().unwrap_or(Value::Null),
        "message": raw_message,
        "author": author.get("name").cloned().unwrap_or(Value::Null),
        "author_login": item
            .get("author")
            .and_then(|author| author.get("login"))
            .cloned()
            .unwrap_or(Value::Null),
        "date": author.get("date").cloned().unwrap_or(Value::Null),
        "parents": parents,
        "html_url": item.get("html_url").cloned().unwrap_or(Value::Null),
    });
    shorten_message(&mut commit);
    commit
}

fn strip_pull_requests(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .filter(|item| item.get("pull_request").is_none())
                .collect(),
        ),
        other => other,
    }
}

fn push_paging(pairs: &mut Vec<(&'static str, String)>, req: &GithubRequest) {
    if let Some(page) = req.page {
        pairs.push(("page", page.to_string()));
    }
    if let Some(per_page) = req.per_page {
        pairs.push(("per_page", per_page.to_string()));
    }
}

fn query_string(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (name, value) in pairs {
        if value.is_empty() {
            continue;
        }
        out.push(if out.is_empty() { '?' } else { '&' });
        out.push_str(name);
        out.push('=');
        out.push_str(&encode_segment(value.as_str()));
    }
    out
}

fn percent_encode(input: &str, keep_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn encode_path(input: &str) -> String {
    percent_encode(input, true)
}

fn encode_segment(input: &str) -> String {
    percent_encode(input, false)
}

fn normalize_branch(value: &str) -> String {
    let mut name = value.trim();
    if let Some((_, branch)) = name.split_once(':') {
        name = branch.trim();
    }
    loop {
        let lowered = name.to_ascii_lowercase();
        let prefix_len = ["refs/heads/", "heads/", "refs/"]
            .into_iter()
            .find_map(|prefix| lowered.strip_prefix(prefix).map(|_| prefix.len()));
        match prefix_len {
            Some(len) => name = &name[len..],
            None => match name.strip_prefix('/') {
                Some(rest) => name = rest,
                None => break,
            },
        }
    }
    name.to_owned()
}

fn pr_head_ref(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.contains(':') {
        trimmed.to_owned()
    } else {
        normalize_branch(trimmed)
    }
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let packed = (first << 16) | (second << 8) | third;
        let index = |shift: u32| -> char {
            let value = (packed >> shift) & 0x3F;
            char::from(ALPHABET[value as usize])
        };
        out.push(index(18));
        out.push(index(12));
        out.push(if chunk.len() > 1 { index(6) } else { '=' });
        out.push(if chunk.len() > 2 { index(0) } else { '=' });
    }
    out
}

fn validate_repo(repo: &str) -> Result<(), AppError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad(format!("repo {repo:?} must be exactly `owner/name`")));
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    if repo.len() > MAX_REPO_BYTES || repo.contains("..") || !owner_ok || !name_ok {
        return Err(bad(format!(
            "repo {repo:?} is not a valid GitHub owner/name"
        )));
    }
    Ok(())
}

fn optional_text(field: &str, value: Option<&str>, max: usize) -> Result<(), AppError> {
    if let Some(text) = value {
        if text.len() > max {
            return Err(bad(format!(
                "{field} is {} bytes, over the {max}-byte cap",
                text.len()
            )));
        }
        if text.contains('\0') {
            return Err(bad(format!("{field} contains a NUL byte")));
        }
    }
    Ok(())
}

fn required_text(field: &str, value: Option<&str>, max: usize) -> Result<(), AppError> {
    let Some(text) = value else {
        return Err(bad(format!("{field} is required for this op")));
    };
    if text.trim().is_empty() {
        return Err(bad(format!("{field} must not be empty")));
    }
    optional_text(field, Some(text), max)
}

fn require_number(field: &str, value: Option<u32>) -> Result<(), AppError> {
    match value {
        Some(0) | None => Err(bad(format!("{field} is required and must be >= 1"))),
        Some(_) => Ok(()),
    }
}

fn require_non_empty_list(field: &str, value: Option<&[String]>) -> Result<(), AppError> {
    match value {
        Some(items) if !items.is_empty() => Ok(()),
        _ => Err(bad(format!(
            "{field} is required and must not be empty for this op"
        ))),
    }
}

fn reject_all_state(state: Option<GithubState>) -> Result<(), AppError> {
    if state == Some(GithubState::All) {
        return Err(bad("state must be open or closed for this op".to_owned()));
    }
    Ok(())
}

fn validate_ref(field: &str, value: &str, allow_colon: bool) -> Result<(), AppError> {
    // `owner:branch` names a branch of a fork; both halves follow the same rule.
    let well_formed = |name: &str| crate::ref_name::problem(name).is_none();
    let named = match value.split_once(':') {
        Some((owner, branch)) if allow_colon => well_formed(owner) && well_formed(branch),
        _ => well_formed(value),
    };
    let valid = named
        && value.len() <= MAX_REF_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-' | b'/')
                || (allow_colon && byte == b':')
        });
    if !valid {
        return Err(bad(format!(
            "{field} must be a git ref: 1..={MAX_REF_BYTES} characters of [A-Za-z0-9._/-], no \
             leading '-', no '..', and no part between slashes that is empty, starts with '.' or \
             ends with '.lock'"
        )));
    }
    Ok(())
}

fn validate_hex(field: &str, value: &str) -> Result<(), AppError> {
    let valid = !value.is_empty()
        && value.len() <= 40
        && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid {
        return Err(bad(format!(
            "{field} must be 1..=40 hexadecimal characters"
        )));
    }
    Ok(())
}

fn validate_full_sha(field: &str, value: &str) -> Result<(), AppError> {
    let valid = value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid {
        return Err(bad(format!(
            "{field} must be a full 40-character hexadecimal commit sha"
        )));
    }
    Ok(())
}

fn validate_login(field: &str, login: &str) -> Result<(), AppError> {
    let bytes = login.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_LOGIN_BYTES
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-');
    if !valid {
        return Err(bad(format!(
            "{field} {login:?} must be a GitHub login: 1..={MAX_LOGIN_BYTES} of [A-Za-z0-9-], no \
             leading or trailing hyphen"
        )));
    }
    Ok(())
}

fn validate_labels(labels: &[String]) -> Result<(), AppError> {
    if labels.len() > MAX_LABELS {
        return Err(bad(format!(
            "labels carries {} entries, over the {MAX_LABELS}-label cap",
            labels.len()
        )));
    }
    for label in labels {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(bad(format!(
                "label {label:?} must be 1..={MAX_LABEL_BYTES} bytes"
            )));
        }
        if label.chars().any(char::is_control) {
            return Err(bad(format!("label {label:?} contains control characters")));
        }
    }
    Ok(())
}

fn validate_assignees(assignees: &[String]) -> Result<(), AppError> {
    if assignees.len() > MAX_ASSIGNEES {
        return Err(bad(format!(
            "assignees carries {} entries, over the {MAX_ASSIGNEES}-assignee cap",
            assignees.len()
        )));
    }
    for assignee in assignees {
        validate_login("assignee", assignee)?;
    }
    Ok(())
}

fn validate_reviewers(reviewers: &[String]) -> Result<(), AppError> {
    if reviewers.len() > MAX_REVIEWERS {
        return Err(bad(format!(
            "reviewers carries {} entries, over the {MAX_REVIEWERS}-reviewer cap",
            reviewers.len()
        )));
    }
    for reviewer in reviewers {
        validate_login("reviewer", reviewer)?;
    }
    Ok(())
}

fn validate_thread_id(thread_id: &str) -> Result<(), AppError> {
    let valid = !thread_id.is_empty()
        && thread_id.len() <= MAX_THREAD_ID_BYTES
        && thread_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'='));
    if !valid {
        return Err(bad(format!(
            "thread_id must be 1..={MAX_THREAD_ID_BYTES} characters of [A-Za-z0-9_=-]"
        )));
    }
    Ok(())
}

fn validate_required_checks(required: &[String]) -> Result<(), AppError> {
    if required.len() > MAX_REQUIRED_CHECKS {
        return Err(bad(format!(
            "required_checks carries {} entries, over the {MAX_REQUIRED_CHECKS}-check cap",
            required.len()
        )));
    }
    for name in required {
        if name.trim().is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
            return Err(bad(format!(
                "required_checks entry {name:?} must be 1..=100 bytes without control characters"
            )));
        }
    }
    Ok(())
}

fn validate_changes(changes: &[FileChange]) -> Result<(), AppError> {
    if changes.is_empty() {
        return Err(bad(
            "changes must contain at least one file change".to_owned()
        ));
    }
    if changes.len() > MAX_CHANGES {
        return Err(bad(format!(
            "changes carries {} entries, over the {MAX_CHANGES}-change cap",
            changes.len()
        )));
    }
    let mut total = 0usize;
    for change in changes {
        validate_relative_path(&change.path)?;
        if change.delete && !change.content.is_empty() {
            return Err(bad(format!(
                "change {} sets delete=true and content; they are mutually exclusive",
                change.path
            )));
        }
        if change.encoding == FileEncoding::Base64
            && !change.delete
            && !change.content.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'+' | b'/' | b'=' | b'\n' | b'\r' | b' ')
            })
        {
            return Err(bad(format!(
                "change {} content is not valid base64",
                change.path
            )));
        }
        if change.content.len() > MAX_CHANGE_BYTES {
            return Err(bad(format!(
                "change {} content is {} bytes, over the {MAX_CHANGE_BYTES}-byte cap",
                change.path,
                change.content.len()
            )));
        }
        total = total.saturating_add(change.content.len());
    }
    if total > MAX_TOTAL_CHANGE_BYTES {
        return Err(bad(format!(
            "changes total {total} bytes, over the {MAX_TOTAL_CHANGE_BYTES}-byte cap"
        )));
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() || path.len() > MAX_CHANGE_PATH_BYTES {
        return Err(bad(format!(
            "change path {path:?} must be 1..={MAX_CHANGE_PATH_BYTES} characters"
        )));
    }
    if path.contains('\0') || path.chars().any(char::is_control) {
        return Err(bad(format!(
            "change path {path:?} contains control characters"
        )));
    }
    if path.starts_with('/') || path.contains('\\') || path.ends_with('/') {
        return Err(bad(format!(
            "change path {path:?} is not a relative file path"
        )));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(bad(format!("change path {path:?} escapes the repository")));
        }
    }
    Ok(())
}

fn validate_inputs(inputs: &BTreeMap<String, String>) -> Result<(), AppError> {
    if inputs.len() > MAX_WORKFLOW_INPUTS {
        return Err(bad(format!(
            "inputs carries {} entries, over the {MAX_WORKFLOW_INPUTS}-input cap",
            inputs.len()
        )));
    }
    for (key, value) in inputs {
        let key_ok = !key.is_empty()
            && key.len() <= MAX_WORKFLOW_KEY_BYTES
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        if !key_ok {
            return Err(bad(format!(
                "workflow input key {key:?} must be 1..={MAX_WORKFLOW_KEY_BYTES} of [A-Za-z0-9_-]"
            )));
        }
        if value.len() > MAX_WORKFLOW_VALUE_BYTES || value.contains('\0') {
            return Err(bad(format!(
                "workflow input {key:?} value must be at most {MAX_WORKFLOW_VALUE_BYTES} bytes \
                 without NUL"
            )));
        }
    }
    Ok(())
}

fn validate_workflow_id(value: &str) -> Result<(), AppError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_WORKFLOW_ID_BYTES
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(bad(format!(
            "workflow_id must be 1..={MAX_WORKFLOW_ID_BYTES} of [A-Za-z0-9._-] without '..'"
        )));
    }
    Ok(())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), AppError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_FILTER_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if !valid {
        return Err(bad(format!(
            "{field} must be 1..={MAX_FILTER_BYTES} of [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

fn validate_due_on(value: &str) -> Result<(), AppError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_DUE_ON_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_digit() || matches!(byte, b'-' | b':' | b'T' | b'Z' | b'+' | b'.')
        });
    if !valid {
        return Err(bad(format!(
            "due_on must be an ISO-8601 timestamp of 1..={MAX_DUE_ON_BYTES} characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::body::to_bytes;
    use axum::extract::{OriginalUri, Request, State};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};

    use super::*;

    fn parse_request(value: Value) -> GithubRequest {
        serde_json::from_value(value).expect("request parses")
    }

    fn bad_message(value: Value) -> String {
        let request = parse_request(value);
        match request.validate() {
            Err(AppError::BadRequest(message)) => message,
            other => panic!("expected a bad request, got {other:?}"),
        }
    }

    fn assert_coded(error: AppError, status: StatusCode, code: &str, retryable: bool) {
        match error {
            AppError::Coded {
                status: actual,
                code: actual_code,
                retryable: actual_retryable,
                ..
            } => {
                assert_eq!(actual, status, "status");
                assert_eq!(actual_code, code, "code");
                assert_eq!(actual_retryable, retryable, "retryable");
            }
            other => panic!("expected a coded error, got {other:?}"),
        }
    }

    #[test]
    fn every_op_round_trips_through_its_wire_spelling() {
        for op in ALL_OPS {
            assert_eq!(GithubOp::parse(op.as_str()), Some(op));
            let value = serde_json::to_value(op).expect("serialize op");
            assert_eq!(value, json!(op.as_str()));
        }
        assert_eq!(GithubOp::parse("not_an_op"), None);
        assert_eq!(GithubOp::parse("issues.create"), None);
    }

    #[test]
    fn request_rejects_unknown_fields_and_unknown_ops() {
        assert!(
            serde_json::from_value::<GithubRequest>(json!({
                "op": "issues_get",
                "repo": "o/r",
                "bogus": 1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<GithubRequest>(json!({
                "op": "issues_destroy",
                "repo": "o/r"
            }))
            .is_err()
        );
        let parsed = parse_request(json!({
            "op": "workflows_dispatch",
            "repo": "o/r",
            "workflow_id": "ci.yml",
            "ref": "main",
            "inputs": {"target": "x"},
            "changes": [{"path": "a.txt", "content": "hi"}]
        }));
        assert_eq!(parsed.git_ref.as_deref(), Some("main"));
        assert_eq!(parsed.changes.as_ref().map(Vec::len), Some(1));
        assert_eq!(parsed.inputs.as_ref().map(BTreeMap::len), Some(1));
    }

    #[test]
    fn validation_bounds_text_lists_refs_and_paths() {
        let long = "x".repeat(MAX_TITLE_BYTES + 1);
        assert!(
            bad_message(json!({
                "op": "issues_create",
                "repo": "o/r",
                "title": long
            }))
            .contains("title")
        );
        assert!(
            bad_message(json!({
                "op": "issues_create",
                "repo": "o/r",
                "title": "ok",
                "labels": ["a".repeat(MAX_LABEL_BYTES + 1)]
            }))
            .contains("label")
        );
        assert!(
            bad_message(json!({
                "op": "issues_create",
                "repo": "o/r",
                "title": "ok",
                "assignees": ["-bad"]
            }))
            .contains("login")
        );
        for repo in ["owner", "a/b/c", "a b/c", "a/..", ".x/y", ""] {
            assert!(bad_message(json!({"op": "issues_list", "repo": repo})).contains("repo"));
        }
        for branch in ["", "/main", "main/", "main..x", "-main", "main x"] {
            assert!(
                bad_message(json!({
                    "op": "branches_get",
                    "repo": "o/r",
                    "branch": branch
                }))
                .contains("branch")
            );
        }
        assert!(
            bad_message(json!({
                "op": "commits_create_file_changes",
                "repo": "o/r",
                "branch": "feature/x",
                "message": "m",
                "changes": [{"path": "../escape", "content": "x"}]
            }))
            .contains("escapes")
        );
        assert!(
            bad_message(json!({
                "op": "commits_create_file_changes",
                "repo": "o/r",
                "branch": "feature/x",
                "message": "m",
                "changes": [{"path": "a.txt", "content": "x", "delete": true}]
            }))
            .contains("mutually exclusive")
        );
        assert!(
            bad_message(json!({
                "op": "workflows_dispatch",
                "repo": "o/r",
                "workflow_id": "../ci.yml",
                "ref": "main"
            }))
            .contains("workflow_id")
        );
        assert!(
            bad_message(json!({
                "op": "workflows_dispatch",
                "repo": "o/r",
                "workflow_id": "ci.yml",
                "ref": "main",
                "inputs": {"bad key": "x"}
            }))
            .contains("input key")
        );
    }

    #[test]
    fn commits_create_file_changes_expected_head_sha_must_be_a_full_hex_sha() {
        for bad_sha in [
            "",
            "abc123",
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef012345678",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let message = bad_message(json!({
                "op": "commits_create_file_changes",
                "repo": "o/r",
                "branch": "feature/x",
                "message": "m",
                "changes": [{"path": "a.txt", "content": "x"}],
                "expected_head_sha": bad_sha
            }));
            assert!(
                message.contains("expected_head_sha"),
                "{bad_sha:?}: {message}"
            );
        }
        let good = "0123456789abcdef0123456789abcdef01234567";
        let parsed = parse_request(json!({
            "op": "commits_create_file_changes",
            "repo": "o/r",
            "branch": "feature/x",
            "message": "m",
            "changes": [{"path": "a.txt", "content": "x"}],
            "expected_head_sha": good
        }));
        parsed.validate().expect("a full 40-hex sha is accepted");
        assert_eq!(parsed.expected_head_sha.as_deref(), Some(good));
        let absent = parse_request(json!({
            "op": "commits_create_file_changes",
            "repo": "o/r",
            "branch": "feature/x",
            "message": "m",
            "changes": [{"path": "a.txt", "content": "x"}]
        }));
        absent
            .validate()
            .expect("expected_head_sha stays optional with enforcement");
        assert_eq!(absent.expected_head_sha, None);
    }

    #[test]
    fn the_advertised_feature_names_the_enforced_op_and_field() {
        assert_eq!(
            FEATURE_COMMITS_CREATE_FILE_CHANGES_EXPECTED_HEAD_SHA,
            format!(
                "{}.{}",
                GithubOp::CommitsCreateFileChanges.as_str(),
                FIELD_EXPECTED_HEAD_SHA
            )
        );
        assert!(
            GITHUB_GATEWAY_FEATURES
                .contains(&FEATURE_COMMITS_CREATE_FILE_CHANGES_EXPECTED_HEAD_SHA)
        );
    }

    #[test]
    fn validation_requires_the_fields_each_op_needs() {
        assert!(bad_message(json!({"op": "issues_get", "repo": "o/r"})).contains("issue_number"));
        assert!(bad_message(json!({"op": "issues_create", "repo": "o/r"})).contains("title"));
        assert!(
            bad_message(json!({"op": "issues_update", "repo": "o/r", "issue_number": 1}))
                .contains("at least one")
        );
        assert!(
            bad_message(json!({
                "op": "issues_update",
                "repo": "o/r",
                "issue_number": 1,
                "state": "all"
            }))
            .contains("state must be open or closed")
        );
        assert!(
            bad_message(json!({
                "op": "issues_labels_add",
                "repo": "o/r",
                "issue_number": 1,
                "labels": []
            }))
            .contains("labels")
        );
        assert!(
            bad_message(json!({
                "op": "pulls_review",
                "repo": "o/r",
                "pull_number": 2,
                "review_event": "request_changes"
            }))
            .contains("body")
        );
        assert!(
            bad_message(json!({
                "op": "pulls_create",
                "repo": "o/r",
                "title": "t"
            }))
            .contains("head")
        );
        assert!(
            bad_message(json!({
                "op": "actions_runs_get",
                "repo": "o/r"
            }))
            .contains("run_id")
        );
        assert!(
            bad_message(json!({
                "op": "pulls_list_files",
                "repo": "o/r"
            }))
            .contains("pull_number")
        );
        assert!(
            bad_message(json!({
                "op": "pulls_list_files",
                "repo": "o/r",
                "pull_number": 1,
                "per_page": MAX_PER_PAGE + 1
            }))
            .contains("per_page")
        );
        assert!(
            parse_request(json!({
                "op": "pulls_list_files",
                "repo": "o/r",
                "pull_number": 1,
                "page": 2,
                "per_page": 50
            }))
            .validate()
            .is_ok()
        );
        assert!(
            bad_message(json!({
                "op": "branches_create",
                "repo": "o/r",
                "branch": "feature/x",
                "sha": "0123456789abcdef0123456789abcdef01234567",
                "base": "main"
            }))
            .contains("not both")
        );
        assert!(
            parse_request(json!({
                "op": "pulls_review",
                "repo": "o/r",
                "pull_number": 2,
                "review_event": "approve"
            }))
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn parity_ops_validate_required_and_bounded_inputs() {
        assert!(bad_message(json!({"op": "repo_tree", "repo": "o/r"})).contains("sha or ref"));
        assert!(
            bad_message(json!({
                "op": "repo_tree",
                "repo": "o/r",
                "sha": "main",
                "ref": "main"
            }))
            .contains("not both")
        );
        assert!(
            parse_request(json!({"op": "repo_tree", "repo": "o/r", "ref": "main"}))
                .validate()
                .is_ok()
        );
        assert!(
            bad_message(json!({
                "op": "repo_contents",
                "repo": "o/r",
                "path": "../escape"
            }))
            .contains("escapes")
        );
        assert!(
            parse_request(
                json!({"op": "repo_contents", "repo": "o/r", "path": "src/lib.rs", "ref": "main"})
            )
            .validate()
            .is_ok()
        );
        assert!(
            parse_request(json!({"op": "repo_contents", "repo": "o/r"}))
                .validate()
                .is_ok()
        );
        assert!(bad_message(json!({"op": "code_search", "repo": "o/r"})).contains("query"));
        assert!(
            bad_message(json!({
                "op": "code_search",
                "repo": "o/r",
                "query": "x".repeat(MAX_CODE_QUERY_BYTES + 1)
            }))
            .contains("query")
        );
        assert!(
            parse_request(json!({
                "op": "code_search",
                "repo": "o/r",
                "query": "fn main",
                "per_page": 50
            }))
            .validate()
            .is_ok()
        );
        assert!(bad_message(json!({"op": "commits_checks", "repo": "o/r"})).contains("sha"));
        assert!(
            parse_request(json!({
                "op": "commits_checks",
                "repo": "o/r",
                "sha": "0123456789abcdef0123456789abcdef01234567"
            }))
            .validate()
            .is_ok()
        );
        assert!(
            bad_message(json!({"op": "pulls_mark_ready", "repo": "o/r"})).contains("pull_number")
        );
        assert!(
            parse_request(json!({"op": "pulls_mark_ready", "repo": "o/r", "pull_number": 3}))
                .validate()
                .is_ok()
        );
        // New reads use the source allowlist; mark-ready is an ordinary write.
        let source = vec!["acme/src".to_owned()];
        let output = vec!["acme/out".to_owned()];
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: None,
        };
        assert!(authorize("acme/src", GithubOp::RepoTree, &lists).is_ok());
        assert!(authorize("acme/src", GithubOp::RepoContents, &lists).is_ok());
        assert!(authorize("acme/src", GithubOp::CodeSearch, &lists).is_ok());
        assert!(authorize("acme/src", GithubOp::CommitsChecks, &lists).is_ok());
        assert!(authorize("acme/out", GithubOp::RepoTree, &lists).is_err());
        assert!(authorize("acme/out", GithubOp::PullsMarkReady, &lists).is_ok());
        assert!(authorize("acme/src", GithubOp::PullsMarkReady, &lists).is_err());
    }

    #[test]
    fn allowlists_split_reads_writes_and_elevated_writes() {
        let source = vec!["acme/src".to_owned()];
        let output = vec!["acme/out".to_owned()];
        let admin = vec!["acme/admin".to_owned()];
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        assert!(authorize("acme/src", GithubOp::IssuesGet, &lists).is_ok());
        assert!(authorize("acme/src", GithubOp::PullsListFiles, &lists).is_ok());
        assert!(authorize("acme/out", GithubOp::PullsListFiles, &lists).is_err());
        assert!(authorize("acme/out", GithubOp::IssuesCreate, &lists).is_ok());
        assert!(authorize("acme/admin", GithubOp::PullsMerge, &lists).is_ok());
        assert!(authorize("acme/out", GithubOp::IssuesGet, &lists).is_err());
        assert!(authorize("acme/src", GithubOp::IssuesCreate, &lists).is_err());
        // With an admin list configured, an output-only repo may not merge or control workflows.
        let error = authorize("acme/out", GithubOp::WorkflowsDispatch, &lists)
            .expect_err("elevated write needs the admin list");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
        // Unset (absent) admin_repos inherits the output allowlist.
        let fallback = GithubAllowlists {
            source: &source,
            output: &output,
            admin: None,
        };
        assert!(authorize("acme/out", GithubOp::PullsMerge, &fallback).is_ok());
        // An explicit empty admin_repos denies elevated writes rather than falling back.
        let empty: Vec<String> = Vec::new();
        let denied = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&empty),
        };
        let error = authorize("acme/out", GithubOp::PullsMerge, &denied)
            .expect_err("explicit empty admin_repos must deny elevated writes");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
        let error = authorize("other/repo", GithubOp::IssuesList, &lists)
            .expect_err("not on the read allowlist");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
    }

    #[test]
    fn protected_branch_comparison_normalises_and_protects_main_and_default() {
        assert!(is_protected_branch("main", Some("trunk")));
        assert!(is_protected_branch("Master", Some("trunk")));
        assert!(is_protected_branch("refs/heads/main", None));
        assert!(!is_protected_branch("heads/Feature/Main", Some("trunk")));
        assert!(is_protected_branch("trunk", Some("trunk")));
        assert!(is_protected_branch("refs/heads/trunk", Some("trunk")));
        assert!(!is_protected_branch("feature/x", Some("trunk")));
        assert!(is_protected_branch("", Some("trunk")), "empty fails closed");
        assert!(is_protected_branch("./trunk", Some("trunk")));
        for (value, colon) in [("./main", false), ("main/.", false), ("me:./main", true)] {
            assert!(validate_ref("branch", value, colon).is_err(), "{value}");
        }
        assert!(validate_ref("head", "me:lane/unit", true).is_ok());
        assert_eq!(normalize_branch("refs/heads/feature/x"), "feature/x");
        assert_eq!(normalize_branch("owner:refs/heads/main"), "main");
    }

    #[test]
    fn encoders_escape_url_syntax() {
        assert_eq!(encode_path("feature/x y"), "feature/x%20y");
        assert_eq!(encode_segment("a/b"), "a%2Fb");
        assert_eq!(encode_segment("bug fix"), "bug%20fix");
        assert_eq!(
            query_string(&[("state", "open".to_owned()), ("labels", "a,b".to_owned())]),
            "?state=open&labels=a%2Cb"
        );
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn check_verdict_is_three_valued_and_never_green_on_nothing() {
        let empty = evaluate_checks(&[], &json!({"state": "pending", "statuses": []}), None, &[]);
        assert_eq!(empty["verdict"], "pending");
        assert_eq!(empty["total"], 0);

        let running = evaluate_checks(
            &[json!({"id": 1, "name": "ci", "status": "in_progress", "conclusion": null})],
            &json!({"state": "pending", "statuses": []}),
            None,
            &[],
        );
        assert_eq!(running["verdict"], "pending");

        let failed = evaluate_checks(
            &[json!({"id": 2, "name": "ci", "status": "completed", "conclusion": "failure"})],
            &json!({"state": "failure", "statuses": []}),
            None,
            &[],
        );
        assert_eq!(failed["verdict"], "failed");
        assert_eq!(failed["failed_names"], json!(["ci"]));

        let passed = evaluate_checks(
            &[
                json!({"id": 3, "name": "ci", "status": "completed", "conclusion": "success"}),
                json!({"id": 4, "name": "lint", "status": "completed", "conclusion": "neutral"}),
            ],
            &json!({"state": "pending", "statuses": []}),
            Some(1),
            &["ci".to_owned()],
        );
        assert_eq!(passed["verdict"], "passed");
        assert_eq!(passed["succeeded"], 1);

        let skipped_only = evaluate_checks(
            &[json!({"id": 5, "name": "ci", "status": "completed", "conclusion": "skipped"})],
            &json!({"state": "success", "statuses": []}),
            None,
            &[],
        );
        assert_eq!(skipped_only["verdict"], "pending");

        let missing_required = evaluate_checks(
            &[json!({"id": 6, "name": "ci", "status": "completed", "conclusion": "success"})],
            &json!({"state": "success", "statuses": []}),
            None,
            &["audit".to_owned()],
        );
        assert_eq!(missing_required["verdict"], "pending");
        assert_eq!(missing_required["missing_required"], json!(["audit"]));
    }

    #[derive(Clone)]
    struct StubState {
        private: bool,
        unexpected: Arc<AtomicUsize>,
        last_pull_files_uri: Arc<Mutex<Option<String>>>,
    }

    async fn stub_token() -> Json<Value> {
        Json(json!({"token": "ghs_test"}))
    }

    async fn stub_repo(State(stub): State<StubState>) -> Json<Value> {
        Json(json!({
            "full_name": "fixture/gateway",
            "private": stub.private,
            "default_branch": "main"
        }))
    }

    async fn stub_issue() -> Json<Value> {
        Json(json!({"number": 1, "title": "hello", "state": "open"}))
    }

    async fn stub_issue_create() -> Json<Value> {
        Json(json!({"number": 1, "title": "hello", "state": "open"}))
    }

    async fn stub_org_repos() -> Json<Value> {
        Json(json!([
            {"full_name": "fixture/gateway", "private": true},
            {"full_name": "other/secret", "private": true}
        ]))
    }

    async fn stub_pull_files(
        State(stub): State<StubState>,
        OriginalUri(uri): OriginalUri,
    ) -> Json<Value> {
        *stub.last_pull_files_uri.lock().expect("stub mutex") =
            uri.path_and_query().map(|value| value.as_str().to_owned());
        Json(json!([
            {"filename": "src/lib.rs", "status": "modified", "additions": 3, "deletions": 1}
        ]))
    }

    async fn stub_unexpected(State(stub): State<StubState>) -> (StatusCode, Json<Value>) {
        stub.unexpected.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"message": "unexpected"})),
        )
    }

    type StubServer = (String, Arc<AtomicUsize>, Arc<Mutex<Option<String>>>);

    async fn stub_server(private: bool) -> StubServer {
        let unexpected = Arc::new(AtomicUsize::new(0));
        let last_pull_files_uri = Arc::new(Mutex::new(None));
        let router = Router::new()
            .route("/app/installations/{id}/access_tokens", post(stub_token))
            .route("/repos/{owner}/{repo}", get(stub_repo))
            .route("/orgs/{owner}/repos", get(stub_org_repos))
            .route("/repos/{owner}/{repo}/issues/{number}", get(stub_issue))
            .route("/repos/{owner}/{repo}/issues", post(stub_issue_create))
            .route(
                "/repos/{owner}/{repo}/pulls/{number}/files",
                get(stub_pull_files),
            )
            .fallback(stub_unexpected)
            .with_state(StubState {
                private,
                unexpected: Arc::clone(&unexpected),
                last_pull_files_uri: Arc::clone(&last_pull_files_uri),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let address = listener.local_addr().expect("stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{address}"), unexpected, last_pull_files_uri)
    }

    fn test_app(base: &str) -> GitHubApp {
        GitHubApp::with_signer("1", "2", base, |_| Ok(vec![1u8; 256]))
    }

    fn lists_for(repo: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
        (vec![repo.to_owned()], vec![repo.to_owned()], Vec::new())
    }

    #[tokio::test]
    async fn read_operation_returns_github_state_through_the_app_token() {
        let (base, unexpected, _) = stub_server(true).await;
        let app = test_app(&base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({
            "op": "issues_get",
            "repo": "fixture/gateway",
            "issue_number": 1
        }));
        let value = execute(Some(&app), &lists, &req).await.expect("issue read");
        assert_eq!(value["number"], 1);
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_sandbox_owner_read_uses_the_public_app_identity() {
        let (public, public_unexpected, _) = stub_server(true).await;
        let app = test_app("http://127.0.0.1:1").with_public_signer(
            &["conveyor-coding"],
            "5029921",
            "170529260",
            &public,
            |_| Ok(vec![1u8; 256]),
        );
        let (source, output, admin) = lists_for("conveyor-coding/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({
            "op": "issues_get",
            "repo": "conveyor-coding/gateway",
            "issue_number": 1
        }));
        let value = execute(Some(&app), &lists, &req)
            .await
            .expect("sandbox issue read");
        assert_eq!(value["number"], 1);
        assert_eq!(public_unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn allowlisted_public_repo_write_is_allowed() {
        let (base, unexpected, _) = stub_server(false).await;
        let app = test_app(&base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({
            "op": "issues_create",
            "repo": "fixture/gateway",
            "title": "hello"
        }));
        let value = execute(Some(&app), &lists, &req)
            .await
            .expect("allowlisted public repo write reaches GitHub");
        assert_eq!(value["number"], 1);
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn default_branch_write_is_refused_before_any_mutation() {
        let (base, unexpected, _) = stub_server(false).await;
        let app = test_app(&base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        for body in [
            json!({
                "op": "commits_create_file_changes",
                "repo": "fixture/gateway",
                "branch": "main",
                "message": "m",
                "changes": [{"path": "a.txt", "content": "hi"}]
            }),
            json!({
                "op": "branches_delete",
                "repo": "fixture/gateway",
                "branch": "refs/heads/main"
            }),
            json!({
                "op": "branches_create",
                "repo": "fixture/gateway",
                "branch": "master",
                "sha": "0123456789abcdef0123456789abcdef01234567"
            }),
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "main"
            }),
        ] {
            let req = parse_request(body);
            let error = execute(Some(&app), &lists, &req)
                .await
                .expect_err("default branch writes are refused");
            assert_coded(
                error,
                StatusCode::FORBIDDEN,
                "github_permission_denied",
                false,
            );
        }
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pulls_list_files_reads_one_bounded_page() {
        let (base, unexpected, last_uri) = stub_server(true).await;
        let app = test_app(&base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({
            "op": "pulls_list_files",
            "repo": "fixture/gateway",
            "pull_number": 7,
            "page": 2,
            "per_page": 50
        }));
        let value = execute(Some(&app), &lists, &req)
            .await
            .expect("pull files read");
        assert_eq!(value[0]["filename"], "src/lib.rs");
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
        assert_eq!(
            last_uri.lock().expect("stub mutex").as_deref(),
            Some("/repos/fixture/gateway/pulls/7/files?page=2&per_page=50")
        );
    }

    #[tokio::test]
    async fn allowlist_is_checked_before_the_app_or_any_github_call() {
        let (base, unexpected, _) = stub_server(true).await;
        let app = test_app(&base);
        let source: Vec<String> = vec!["fixture/allowed".to_owned()];
        let output: Vec<String> = vec!["fixture/allowed".to_owned()];
        let admin: Vec<String> = Vec::new();
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({
            "op": "issues_list",
            "repo": "fixture/denied"
        }));
        let error = execute(Some(&app), &lists, &req)
            .await
            .expect_err("off-allowlist read");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn repos_get_reads_one_allowlisted_repository() {
        let (base, unexpected, _) = stub_server(true).await;
        let app = test_app(&base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({"op": "repos_get", "repo": "fixture/gateway"}));
        let value = execute(Some(&app), &lists, &req)
            .await
            .expect("repository read");
        assert_eq!(value["full_name"], "fixture/gateway");
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn repos_list_filters_to_the_source_allowlist_and_refuses_disallowed_owners() {
        let (base, unexpected, _) = stub_server(true).await;
        let app = test_app(&base);
        let source: Vec<String> = vec!["fixture/*".to_owned()];
        let output: Vec<String> = vec!["fixture/*".to_owned()];
        let admin: Vec<String> = Vec::new();
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(json!({"op": "repos_list", "owner": "fixture"}));
        let value = execute(Some(&app), &lists, &req)
            .await
            .expect("repository listing");
        let listed = value.as_array().expect("array");
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0]["full_name"], "fixture/gateway");
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);

        let denied = parse_request(json!({"op": "repos_list", "owner": "other"}));
        let error = execute(Some(&app), &lists, &denied)
            .await
            .expect_err("off-allowlist owner");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
        assert_eq!(unexpected.load(Ordering::Relaxed), 0);

        assert!(
            parse_request(json!({"op": "repos_list"}))
                .validate()
                .expect_err("owner is required")
                .to_string()
                .contains("owner")
        );
        assert!(
            parse_request(json!({"op": "repos_list", "owner": "fixture", "repo": "fixture/x"}))
                .validate()
                .expect_err("repo is refused on repos_list")
                .to_string()
                .contains("not repo")
        );
        assert!(
            parse_request(json!({"op": "repos_list", "owner": "fixture", "page": 0}))
                .validate()
                .is_err(),
            "page bounds still apply"
        );
    }

    #[test]
    fn authorize_owner_honours_global_wildcards_org_patterns_and_exact_entries() {
        let empty: Vec<String> = Vec::new();
        let check = |source: &[String], owner: &str| {
            let lists = GithubAllowlists {
                source,
                output: &empty,
                admin: None,
            };
            authorize_owner(owner, &lists)
        };
        for entry in ["*/*", "*"] {
            let source = vec![entry.to_owned()];
            assert!(
                check(&source, "nonagenticai").is_ok(),
                "{entry} allows any owner"
            );
            assert!(
                check(&source, "someone-else").is_ok(),
                "{entry} allows any owner"
            );
        }
        let org = vec!["fixture/*".to_owned()];
        assert!(check(&org, "fixture").is_ok());
        assert!(
            check(&org, "FIXTURE").is_ok(),
            "owner match is case-insensitive"
        );
        assert!(
            check(&org, "other").is_err(),
            "org wildcard is owner-scoped"
        );
        let exact = vec!["fixture/gateway".to_owned()];
        assert!(check(&exact, "fixture").is_ok());
        let error = check(&exact, "other").expect_err("unrelated owner is denied");
        assert_coded(
            error,
            StatusCode::FORBIDDEN,
            "github_permission_denied",
            false,
        );
        assert!(
            check(&empty, "fixture").is_err(),
            "an empty allowlist denies every owner"
        );
    }

    #[tokio::test]
    async fn repos_list_with_global_wildcard_allows_any_owner() {
        let (base, unexpected, _) = stub_server(true).await;
        let app = test_app(&base);
        for entry in ["*/*", "*"] {
            let source: Vec<String> = vec![entry.to_owned()];
            let output: Vec<String> = vec![entry.to_owned()];
            let admin: Vec<String> = Vec::new();
            let lists = GithubAllowlists {
                source: &source,
                output: &output,
                admin: Some(&admin),
            };
            let req = parse_request(json!({"op": "repos_list", "owner": "other"}));
            let value = execute(Some(&app), &lists, &req)
                .await
                .expect("wildcard allows any owner");
            let listed = value.as_array().expect("array");
            // Every returned entry still passes `repo_allowed`; under `*/*` that admits every
            // repository the credential can access (the stub returns two).
            assert_eq!(listed.len(), 2, "{entry}: {listed:?}");
            assert!(listed.iter().all(|item| {
                item["full_name"]
                    .as_str()
                    .is_some_and(|name| repo_allowed(&source, name))
            }));
            assert_eq!(unexpected.load(Ordering::Relaxed), 0);
        }
    }

    const CLAIM_BASE_SHA: &str = "1111111111111111111111111111111111111111";
    const CLAIM_TREE_SHA: &str = "3333333333333333333333333333333333333333";
    const CLAIM_MARKER_SHA: &str = "2222222222222222222222222222222222222222";
    const CLAIM_EXISTING_SHA: &str = "4444444444444444444444444444444444444444";
    const CLAIM_PROBE_SHA: &str = "5555555555555555555555555555555555555555";
    const CLAIM_TRAILER: &str =
        "Signed-off-by: fixture-app[bot] <7+fixture-app[bot]@users.noreply.github.com>";

    fn claim_author() -> Value {
        json!({
            "name": "fixture-app[bot]",
            "email": "7+fixture-app[bot]@users.noreply.github.com"
        })
    }

    #[derive(Clone)]
    enum RefLookup {
        Missing,
        Existing(String),
        ServerError,
    }

    #[derive(Clone)]
    struct ClaimStubState {
        base_branch: String,
        base_sha: String,
        base_tree_sha: String,
        marker_sha: String,
        ref_lookup: RefLookup,
        /// The author GitHub reports for each created commit, in order; the last one repeats.
        authors: Arc<Mutex<Vec<Value>>>,
        requests: Arc<Mutex<Vec<RecordedClaimRequest>>>,
        unexpected: Arc<AtomicUsize>,
    }

    #[derive(Debug, Clone, PartialEq)]
    struct RecordedClaimRequest {
        method: String,
        path: String,
        body: Option<Value>,
    }

    impl ClaimStubState {
        /// Answer a commit creation with the next author and a sha that tells the unsigned
        /// identity probe from the signed marker.
        fn created_commit(&self, body: Option<&Value>) -> Response {
            let mut authors = self.authors.lock().expect("stub mutex");
            let author = if authors.len() > 1 {
                authors.remove(0)
            } else {
                authors.first().cloned().unwrap_or(Value::Null)
            };
            let signed = body
                .and_then(|value| value["message"].as_str())
                .is_some_and(|message| message.contains("Signed-off-by: "));
            let sha = if signed {
                self.marker_sha.as_str()
            } else {
                CLAIM_PROBE_SHA
            };
            (
                StatusCode::CREATED,
                Json(json!({"sha": sha, "author": author})),
            )
                .into_response()
        }
    }

    async fn claim_stub_handler(State(stub): State<ClaimStubState>, request: Request) -> Response {
        let method = request.method().as_str().to_owned();
        let path = request.uri().path().to_owned();
        let bytes = to_bytes(request.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default();
        let body = if bytes.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(&bytes[..]).ok()
        };
        if method == "POST" && path.starts_with("/app/installations/") {
            return (StatusCode::OK, Json(json!({"token": "ghs_test"}))).into_response();
        }
        stub.requests
            .lock()
            .expect("stub mutex")
            .push(RecordedClaimRequest {
                method: method.clone(),
                path: path.clone(),
                body: body.clone(),
            });
        if method == "GET" && path == "/repos/fixture/gateway" {
            return (
                StatusCode::OK,
                Json(json!({
                    "full_name": "fixture/gateway",
                    "private": true,
                    "default_branch": "main",
                })),
            )
                .into_response();
        }
        if method == "GET"
            && let Some(branch) = path.strip_prefix("/repos/fixture/gateway/git/ref/heads/")
        {
            if branch == stub.base_branch.as_str() {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "ref": format!("refs/heads/{branch}"),
                        "object": {"sha": &stub.base_sha},
                    })),
                )
                    .into_response();
            }
            return match &stub.ref_lookup {
                RefLookup::Missing => {
                    (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response()
                }
                RefLookup::Existing(sha) => (
                    StatusCode::OK,
                    Json(json!({
                        "ref": format!("refs/heads/{branch}"),
                        "object": {"sha": sha},
                    })),
                )
                    .into_response(),
                RefLookup::ServerError => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message": "stub failure"})),
                )
                    .into_response(),
            };
        }
        if method == "GET"
            && let Some(sha) = path.strip_prefix("/repos/fixture/gateway/git/commits/")
            && sha == stub.base_sha.as_str()
        {
            return (
                StatusCode::OK,
                Json(json!({"sha": sha, "tree": {"sha": &stub.base_tree_sha}})),
            )
                .into_response();
        }
        if method == "POST" && path == "/repos/fixture/gateway/git/commits" {
            return stub.created_commit(body.as_ref());
        }
        if method == "POST" && path == "/repos/fixture/gateway/git/refs" {
            let ref_name = body.as_ref().and_then(|value| value.get("ref")).cloned();
            let sha = body.as_ref().and_then(|value| value.get("sha")).cloned();
            return (
                StatusCode::CREATED,
                Json(json!({"ref": ref_name, "object": {"sha": sha}})),
            )
                .into_response();
        }
        stub.unexpected.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"message": format!("unexpected {method} {path}")})),
        )
            .into_response()
    }

    async fn claim_stub_server(
        ref_lookup: RefLookup,
        base_branch: &str,
    ) -> (String, ClaimStubState) {
        let state = ClaimStubState {
            base_branch: base_branch.to_owned(),
            base_sha: CLAIM_BASE_SHA.to_owned(),
            base_tree_sha: CLAIM_TREE_SHA.to_owned(),
            marker_sha: CLAIM_MARKER_SHA.to_owned(),
            ref_lookup,
            authors: Arc::new(Mutex::new(vec![claim_author()])),
            requests: Arc::new(Mutex::new(Vec::new())),
            unexpected: Arc::new(AtomicUsize::new(0)),
        };
        let router = Router::new()
            .fallback(claim_stub_handler)
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let address = listener.local_addr().expect("stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{address}"), state)
    }

    async fn run_claim(base: &str, body: Value) -> Result<Value, AppError> {
        let app = test_app(base);
        let (source, output, admin) = lists_for("fixture/gateway");
        let lists = GithubAllowlists {
            source: &source,
            output: &output,
            admin: Some(&admin),
        };
        let req = parse_request(body);
        execute(Some(&app), &lists, &req).await
    }

    #[tokio::test]
    async fn branches_claim_creates_an_empty_marker_commit_on_a_fresh_branch() {
        let (base, stub) = claim_stub_server(RefLookup::Missing, "main").await;
        let value = run_claim(
            &base,
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "refs/heads/lane/fresh"
            }),
        )
        .await
        .expect("fresh branch claim");
        assert_eq!(
            value,
            json!({
                "repo": "fixture/gateway",
                "branch": "lane/fresh",
                "base": "main",
                "base_sha": CLAIM_BASE_SHA,
                "sha": CLAIM_MARKER_SHA,
                "tree_sha": CLAIM_TREE_SHA,
                "message": format!("lane: start\n\n{CLAIM_TRAILER}"),
                "signed_off_by":
                    "fixture-app[bot] <7+fixture-app[bot]@users.noreply.github.com>",
                "created": true,
                "marker": true,
            })
        );
        let requests = stub.requests.lock().expect("stub mutex").clone();
        assert_eq!(requests.len(), 7, "{requests:?}");
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/repos/fixture/gateway");
        assert_eq!(requests[1].method, "GET");
        assert_eq!(
            requests[1].path,
            "/repos/fixture/gateway/git/ref/heads/lane/fresh"
        );
        assert_eq!(requests[2].method, "GET");
        assert_eq!(
            requests[2].path,
            "/repos/fixture/gateway/git/ref/heads/main"
        );
        assert_eq!(requests[3].method, "GET");
        assert_eq!(
            requests[3].path,
            format!("/repos/fixture/gateway/git/commits/{CLAIM_BASE_SHA}")
        );
        assert_eq!(requests[4].method, "POST");
        assert_eq!(requests[4].path, "/repos/fixture/gateway/git/commits");
        assert_eq!(
            requests[4].body,
            Some(json!({
                "message": "lane: start",
                "tree": CLAIM_TREE_SHA,
                "parents": [CLAIM_BASE_SHA],
            }))
        );
        assert_eq!(requests[5].method, "POST");
        assert_eq!(requests[5].path, "/repos/fixture/gateway/git/commits");
        assert_eq!(
            requests[5].body,
            Some(json!({
                "message": format!("lane: start\n\n{CLAIM_TRAILER}"),
                "tree": CLAIM_TREE_SHA,
                "parents": [CLAIM_BASE_SHA],
            }))
        );
        assert_eq!(requests[6].method, "POST");
        assert_eq!(requests[6].path, "/repos/fixture/gateway/git/refs");
        assert_eq!(
            requests[6].body,
            Some(json!({
                "ref": "refs/heads/lane/fresh",
                "sha": CLAIM_MARKER_SHA,
            }))
        );
        assert_eq!(stub.unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn branches_claim_signs_off_a_custom_message_as_the_commit_author() {
        let (base, stub) = claim_stub_server(RefLookup::Missing, "main").await;
        let value = run_claim(
            &base,
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "lane/custom",
                "message": "#12 claim: start"
            }),
        )
        .await
        .expect("custom message claim");
        assert_eq!(
            value["message"],
            format!("#12 claim: start\n\n{CLAIM_TRAILER}")
        );
        assert_eq!(stub.unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn branches_claim_creates_no_ref_when_the_commit_author_is_unknown_or_changes() {
        for authors in [
            vec![Value::Null],
            vec![json!({"name": "x", "email": "not-an-address"})],
            vec![
                claim_author(),
                json!({"name": "someone else", "email": "else@example.test"}),
            ],
        ] {
            let (base, stub) = claim_stub_server(RefLookup::Missing, "main").await;
            *stub.authors.lock().expect("stub mutex") = authors;
            let error = run_claim(
                &base,
                json!({
                    "op": "branches_claim",
                    "repo": "fixture/gateway",
                    "branch": "lane/no-identity"
                }),
            )
            .await
            .expect_err("an unusable commit identity is refused");
            assert_coded(error, StatusCode::BAD_GATEWAY, "github_api_error", false);
            let requests = stub.requests.lock().expect("stub mutex").clone();
            assert!(
                requests
                    .iter()
                    .all(|request| request.path != "/repos/fixture/gateway/git/refs"),
                "no ref may be created: {requests:?}"
            );
        }
    }

    #[test]
    fn branches_claim_bounds_the_optional_message() {
        for (message, expected) in [
            ("  ".to_owned(), "must not be empty"),
            ("a\u{1b}b".to_owned(), "control characters"),
            ("x".repeat(MAX_COMMIT_MESSAGE_BYTES + 1), "byte cap"),
        ] {
            let refused = bad_message(json!({
                "op": "branches_claim", "repo": "o/r", "branch": "lane/x", "message": message
            }));
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[tokio::test]
    async fn branches_claim_uses_the_explicit_normalized_base() {
        let (base, stub) = claim_stub_server(RefLookup::Missing, "trunk").await;
        let value = run_claim(
            &base,
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "lane/from-trunk",
                "base": "refs/heads/trunk"
            }),
        )
        .await
        .expect("explicit base claim");
        assert_eq!(value["base"], "trunk");
        assert_eq!(value["base_sha"], CLAIM_BASE_SHA);
        let requests = stub.requests.lock().expect("stub mutex").clone();
        assert_eq!(requests.len(), 7, "{requests:?}");
        assert_eq!(
            requests[2].path,
            "/repos/fixture/gateway/git/ref/heads/trunk"
        );
        assert_eq!(
            requests[5].body,
            Some(json!({
                "message": format!("lane: start\n\n{CLAIM_TRAILER}"),
                "tree": CLAIM_TREE_SHA,
                "parents": [CLAIM_BASE_SHA],
            }))
        );
        assert_eq!(stub.unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn branches_claim_refuses_an_existing_branch_with_409_and_no_writes() {
        let (base, stub) =
            claim_stub_server(RefLookup::Existing(CLAIM_EXISTING_SHA.to_owned()), "main").await;
        let error = run_claim(
            &base,
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "lane/taken"
            }),
        )
        .await
        .expect_err("an existing branch is refused");
        match error {
            AppError::Coded {
                status,
                code,
                message,
                details,
                retryable,
            } => {
                assert_eq!(status, StatusCode::CONFLICT);
                assert_eq!(code, "branch_exists");
                assert!(!retryable);
                assert!(
                    message.contains(CLAIM_EXISTING_SHA),
                    "message names the existing head sha: {message}"
                );
                let details = details.expect("branch_exists carries details");
                assert_eq!(details["repo"], "fixture/gateway");
                assert_eq!(details["branch"], "lane/taken");
                assert_eq!(details["sha"], CLAIM_EXISTING_SHA);
            }
            other => panic!("expected a coded conflict, got {other:?}"),
        }
        let requests = stub.requests.lock().expect("stub mutex").clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(requests[0].path, "/repos/fixture/gateway");
        assert_eq!(
            requests[1].path,
            "/repos/fixture/gateway/git/ref/heads/lane/taken"
        );
        assert!(
            requests.iter().all(|entry| entry.method == "GET"),
            "no commit or ref write was issued: {requests:?}"
        );
        assert_eq!(stub.unexpected.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn branches_claim_propagates_a_non_404_ref_lookup_failure() {
        let (base, stub) = claim_stub_server(RefLookup::ServerError, "main").await;
        let error = run_claim(
            &base,
            json!({
                "op": "branches_claim",
                "repo": "fixture/gateway",
                "branch": "lane/fresh"
            }),
        )
        .await
        .expect_err("a 500 on the existence check is not a free branch");
        assert_coded(error, StatusCode::BAD_GATEWAY, "github_api_error", true);
        let requests = stub.requests.lock().expect("stub mutex").clone();
        assert_eq!(
            requests.len(),
            2,
            "no create request follows the failed lookup: {requests:?}"
        );
        assert!(requests.iter().all(|entry| entry.method == "GET"));
        assert_eq!(stub.unexpected.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn branches_claim_validates_repo_branch_and_base() {
        assert!(bad_message(json!({"op": "branches_claim", "repo": "o/r"})).contains("branch"));
        assert!(bad_message(json!({"op": "branches_claim", "branch": "lane/x"})).contains("repo"));
        assert!(
            bad_message(json!({"op": "branches_claim", "repo": "o/r", "branch": ""}))
                .contains("branch")
        );
        assert!(
            bad_message(json!({
                "op": "branches_claim",
                "repo": "o/r",
                "branch": "lane/x",
                "base": "bad ref"
            }))
            .contains("base")
        );
        assert!(
            parse_request(json!({"op": "branches_claim", "repo": "o/r", "branch": "lane/x"}))
                .validate()
                .is_ok()
        );
    }
}
