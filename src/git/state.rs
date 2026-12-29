//! Tenant-scoped workspace git metadata over durable workspace revisions.
//!
//! No local git repository is stored. Branches point at local commits in Postgres; each commit
//! maps to an immutable workspace revision (the existing `workspace_revisions` snapshot), and
//! each branch remembers its remote base and last explicitly pushed commit. Commit/restore/diff
//! operate only on these metadata rows and existing workspace revision content; pushing and
//! fetching are the only network operations and live in `remote.rs`.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::dev_container::git_checkout::{self, GitTreeFile};
use crate::error::AppError;
use crate::workspace::{
    DiffSummary, Tree, TreeFile, WorkspaceError, diff_trees, is_binary, sha256_hex, validate_path,
};
use crate::workspace_store::{self, WorkspaceMeta, WorkspaceRoot};

use super::merge::{self, ConflictEntry};

/// Default branch created for a workspace that has no git state yet.
pub const DEFAULT_BRANCH: &str = "main";
/// Largest branch name accepted.
pub const MAX_BRANCH_BYTES: usize = 255;
/// Largest commit message accepted.
pub const MAX_COMMIT_MESSAGE_BYTES: usize = 10_000;
/// Largest author/committer string accepted.
pub const MAX_AUTHOR_BYTES: usize = 200;
/// Largest number of explicit commit trailers accepted.
pub const MAX_TRAILERS: usize = 32;
/// Largest explicit trailer accepted.
pub const MAX_TRAILER_BYTES: usize = 300;
/// Largest commit history returned in one status response.
const MAX_STATUS_COMMITS: usize = 50;
/// Largest number of commits loaded for history/merge-base walks.
const MAX_LOADED_COMMITS: i64 = 20_000;
/// Largest number of commits one rebase may replay.
const MAX_REBASE_COMMITS: usize = 200;
/// Largest number of workspace commits materialised into the dev-container checkout.
const MAX_CHECKOUT_COMMITS: usize = 200;
/// Largest number of lines summed over all reported conflict hunks.
const MAX_REPORT_LINES: usize = 2_000;
/// Largest number of working-tree paths listed in status/diff summaries.
const MAX_LISTED_PATHS: usize = 500;
/// Largest number of branches listed at once.
const MAX_BRANCHES_LISTED: usize = 200;
/// Blob GC advisory lock key shared with `workspace_store`.
const BLOB_GC_LOCK: i64 = 4_204_171_001;

/// `POST /api/git/status` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitStatusRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Branch to inspect; omitted uses the workspace's current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// `POST /api/git/diff` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitDiffRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Branch whose head commit anchors `working` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// `working` (branch head/base vs working tree), `base` (revision 0 vs working tree) or
    /// `revisions` (`from_revision` vs `to_revision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Base side for `revisions` mode (default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_revision: Option<i64>,
    /// Head side for `revisions` mode (default the workspace's current revision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_revision: Option<i64>,
    /// Restrict the diff to these exact workspace paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// `POST /api/git/commit` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitCommitRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Commit message, 1..=10000 bytes.
    pub message: String,
    /// Optional author label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional committer label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer: Option<String>,
    /// Explicit trailers appended to the message (for example `Signed-off-by: ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<String>,
    /// Branch to advance; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Workspace revision to map the commit to; omitted uses the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// `POST /api/git/restore` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitRestoreRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Workspace revision whose tree is restored into the working tree.
    pub revision: i64,
    /// Branch to report status for; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/branch` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitBranchRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// `create`, `list` or `switch`.
    pub operation: String,
    /// Branch name for create/switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Source branch name or local commit id for `create`; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/push` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitPushRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Local branch to push; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Allowlisted output repository `owner/name`.
    pub repo: String,
    /// Remote branch name; omitted uses the local branch name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_branch: Option<String>,
    /// Base ref when creating a new remote branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Commit message for the remote commit; omitted derives one from the local commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/fetch` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitFetchRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Allowlisted source repository `owner/name`.
    pub repo: String,
    /// Source ref (branch, tag or commit) to fetch.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Branch to attach the fetched base/commit to; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Make the fetched branch the workspace's current branch.
    #[serde(default)]
    pub switch: bool,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/merge` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitMergeRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Branch to merge into; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Source branch name or local commit id to merge from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Merge commit message; omitted derives `Merge <source> into <branch>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional merge commit author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional merge commit committer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer: Option<String>,
    /// Explicit trailers appended to the merge commit message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/rebase` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitRebaseRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Branch to rebase; omitted uses the current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Branch name or local commit id to rebase onto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onto: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// `POST /api/git/continue` and `POST /api/git/abort` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitOperationRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Branch of the in-progress operation; omitted uses the recorded branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Expected current workspace revision for optimistic concurrency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct BranchRow {
    pub(crate) name: String,
    pub(crate) head_commit: Option<String>,
    pub(crate) base_repo: Option<String>,
    pub(crate) base_ref: Option<String>,
    pub(crate) base_commit: Option<String>,
    pub(crate) pushed_commit: Option<String>,
    pub(crate) pushed_revision: Option<i64>,
    pub(crate) pushed_at: Option<String>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct CommitRow {
    pub(crate) commit_id: String,
    pub(crate) branch: String,
    pub(crate) parent_commit: Option<String>,
    pub(crate) parents: Value,
    pub(crate) revision: i64,
    pub(crate) message: String,
    pub(crate) author: Option<String>,
    pub(crate) committer: Option<String>,
    pub(crate) trailers: Value,
    pub(crate) pushed_commit: Option<String>,
    pub(crate) created_at: String,
    /// Commit creation time as Unix seconds (the timestamp baked into the git commit object).
    pub(crate) created_at_epoch: i64,
}

/// The parents of one commit row (the `parents` array, falling back to `parent_commit`).
pub(crate) fn commit_parents(row: &CommitRow) -> Vec<String> {
    let parsed: Vec<String> = serde_json::from_value(row.parents.clone()).unwrap_or_default();
    if !parsed.is_empty() {
        return parsed;
    }
    row.parent_commit.clone().into_iter().collect()
}

/// The explicit trailers stored on one commit row.
pub(crate) fn commit_trailers(row: &CommitRow) -> Vec<String> {
    serde_json::from_value(row.trailers.clone()).unwrap_or_default()
}

const COMMIT_COLUMNS: &str = "commit_id, branch, parent_commit, parents, revision, message, \
    author, committer, trailers, pushed_commit, \
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at, \
    floor(extract(epoch from created_at))::bigint AS created_at_epoch";

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct FileMetaRow {
    path: String,
    sha256: String,
    mode: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct TreeRow {
    path: String,
    mode: i32,
    bytes: Option<Vec<u8>>,
}

/// One file in a workspace tree manifest: stored metadata plus the git blob SHA-1 derived from
/// the blob's content, without the content itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeMetaRow {
    pub(crate) path: String,
    pub(crate) mode: i32,
    #[allow(dead_code)] // reason: content address for on-demand blob loads in remote push.
    pub(crate) sha256: String,
    #[allow(dead_code)] // reason: manifest size carried alongside the metadata listing.
    pub(crate) size: i64,
    /// Canonical git blob object id: `sha1("blob <len>\0" || content)`, 40 lowercase hex.
    pub(crate) git_sha1: String,
}

impl TreeMetaRow {
    /// Git tree entry mode for the stored workspace mode: `120000` symlink, `100755`
    /// executable, otherwise `100644`.
    #[must_use]
    pub(crate) fn git_mode(&self) -> &'static str {
        if self.mode == crate::workspace::SYMLINK_MODE {
            "120000"
        } else if self.mode & 0o111 != 0 {
            "100755"
        } else {
            "100644"
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct TreeMetaRaw {
    path: String,
    mode: i32,
    sha256: String,
    size: i64,
    git_sha1: Option<String>,
}

pub(crate) fn git_invalid(message: impl Into<String>) -> AppError {
    AppError::coded(StatusCode::BAD_REQUEST, "git_invalid", message)
}

pub(crate) fn branch_not_found(name: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "branch_not_found",
        format!("branch {name:?} does not exist in this workspace"),
    )
}

fn revision_not_found(workspace_id: &str, revision: i64) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "revision_not_found",
        format!("workspace {workspace_id} has no revision {revision}"),
    )
}

pub(crate) fn revision_conflict(workspace_id: &str, current: i64, expected: i64) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "revision_conflict",
        format!("workspace {workspace_id} is at revision {current}, not the expected {expected}"),
    )
    .with_details(json!({"current_revision": current}))
}

fn workspace_not_found(workspace_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {workspace_id}"),
    )
}

fn ws_error(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

fn commit_not_found(commit_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "commit_not_found",
        format!("commit {commit_id:?} does not exist in this workspace"),
    )
}

fn short_commit(commit_id: &str) -> String {
    commit_id.chars().take(12).collect()
}

/// Recorded state of one in-progress merge or rebase.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum OperationState {
    Merge(MergeState),
    Rebase(RebaseState),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MergeState {
    branch: String,
    source_ref: Option<String>,
    source_commit: String,
    pre_head_commit: Option<String>,
    pre_revision: i64,
    message: String,
    author: Option<String>,
    committer: Option<String>,
    trailers: Vec<String>,
    conflicts: Vec<ConflictEntry>,
    conflict_revision: i64,
    truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RebaseState {
    branch: String,
    onto_ref: Option<String>,
    onto_commit: String,
    pre_head_commit: String,
    pre_revision: i64,
    current_head: String,
    remaining: Vec<ReplayCommitState>,
    conflicts: Vec<ConflictEntry>,
    conflict_revision: i64,
    truncated: bool,
    replayed: usize,
    total_commits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplayCommitState {
    commit_id: String,
    revision: i64,
    message: String,
    author: Option<String>,
    committer: Option<String>,
    trailers: Vec<String>,
    parent_commit: Option<String>,
}

impl OperationState {
    fn branch(&self) -> &str {
        match self {
            Self::Merge(state) => &state.branch,
            Self::Rebase(state) => &state.branch,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Merge(_) => "merge",
            Self::Rebase(_) => "rebase",
        }
    }

    fn report_json(&self) -> Value {
        match self {
            Self::Merge(state) => conflict_report_json(
                "merge",
                &state.branch,
                state.source_ref.as_deref(),
                state.conflict_revision,
                &state.conflicts,
                state.truncated,
            ),
            Self::Rebase(state) => conflict_report_json(
                "rebase",
                &state.branch,
                state.onto_ref.as_deref(),
                state.conflict_revision,
                &state.conflicts,
                state.truncated,
            ),
        }
    }
}

async fn load_operation(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<OperationState>, AppError> {
    let row: Option<(String, Value)> = sqlx::query_as(
        "SELECT kind, state FROM workspace_git_operations \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    let Some((_kind, value)) = row else {
        return Ok(None);
    };
    let state: OperationState = serde_json::from_value(value).map_err(|error| {
        AppError::Unavailable(format!("stored git operation state is unreadable: {error}"))
    })?;
    Ok(Some(state))
}

async fn ensure_no_operation(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<(), AppError> {
    if let Some(state) = load_operation(pool, tenant, workspace_id).await? {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "operation_in_progress",
            format!(
                "a git {} is in progress on branch {:?}; resolve conflicts and call \
                 /api/git/continue, or call /api/git/abort",
                state.kind(),
                state.branch()
            ),
        )
        .with_details(json!({
            "kind": state.kind(),
            "branch": state.branch(),
            "report": state.report_json(),
        })));
    }
    Ok(())
}

async fn save_operation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    state: &OperationState,
) -> Result<(), AppError> {
    let value = serde_json::to_value(state)
        .map_err(|_| AppError::Unavailable("operation state could not be serialised".to_owned()))?;
    sqlx::query(
        r"
        INSERT INTO workspace_git_operations
            (tenant_id, workspace_id, kind, branch, state, updated_at)
        VALUES ($1, $2::uuid, $3, $4, $5, now())
        ON CONFLICT (workspace_id) DO UPDATE SET
            kind = EXCLUDED.kind, branch = EXCLUDED.branch,
            state = EXCLUDED.state, updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(state.kind())
    .bind(state.branch())
    .bind(value)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn clear_operation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM workspace_git_operations \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn operation_status(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Value, AppError> {
    let Some(state) = load_operation(pool, tenant, workspace_id).await? else {
        return Ok(Value::Null);
    };
    Ok(state.report_json())
}

fn conflict_report_json(
    operation: &str,
    branch: &str,
    source: Option<&str>,
    revision: i64,
    conflicts: &[ConflictEntry],
    truncated: bool,
) -> Value {
    let mut conflicts_json = Vec::new();
    let mut reported_truncated = truncated || conflicts.len() > merge::MAX_REPORTED_CONFLICT_PATHS;
    let mut total_lines = 0usize;
    for entry in conflicts.iter().take(merge::MAX_REPORTED_CONFLICT_PATHS) {
        let mut hunks_json = Vec::new();
        for hunk in &entry.hunks {
            if total_lines >= MAX_REPORT_LINES {
                reported_truncated = true;
                break;
            }
            let mut lines: Vec<String> = Vec::new();
            for line in &hunk.lines {
                if total_lines >= MAX_REPORT_LINES {
                    reported_truncated = true;
                    break;
                }
                lines.push(line.clone());
                total_lines += 1;
            }
            hunks_json.push(json!({
                "start_line": hunk.start_line,
                "lines": lines,
            }));
        }
        conflicts_json.push(json!({
            "path": entry.path,
            "binary": entry.binary,
            "hunks": hunks_json,
        }));
    }
    json!({
        "operation": operation,
        "branch": branch,
        "source": source,
        "revision": revision,
        "conflicts": conflicts_json,
        "total_conflicts": conflicts.len(),
        "truncated": reported_truncated,
    })
}

fn conflict_error(code: &'static str, report: Value) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        code,
        "the operation stopped with conflicts; resolve the marked files and call \
         /api/git/continue, or call /api/git/abort",
    )
    .with_details(report)
}

#[allow(clippy::needless_pass_by_value)] // reason: passed as a `map_err` handler.
fn too_many_conflicts(error: merge::TooManyConflicts) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "merge_too_many_conflicts",
        format!(
            "the operation produced {} conflicting paths, over the {}-path cap",
            error.count,
            merge::MAX_STORED_CONFLICT_PATHS
        ),
    )
}

fn tree_file_mode(file: &TreeFile) -> i32 {
    if file.symlink {
        crate::workspace::SYMLINK_MODE
    } else if file.executable {
        493
    } else {
        420
    }
}

fn tree_file_binary(file: &TreeFile) -> bool {
    !file.symlink && is_binary(&file.data)
}

/// One commit row to insert inside a caller's transaction.
pub(crate) struct NewCommit<'a> {
    pub(crate) commit_id: &'a str,
    pub(crate) branch: &'a str,
    pub(crate) parent_commit: Option<&'a str>,
    pub(crate) parents: &'a [String],
    pub(crate) revision: i64,
    pub(crate) message: &'a str,
    pub(crate) author: Option<&'a str>,
    pub(crate) committer: Option<&'a str>,
    pub(crate) trailers: &'a [String],
    /// Unix-seconds commit timestamp baked into the git commit object.
    pub(crate) committed_at: i64,
}

pub(crate) async fn insert_commit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    commit: NewCommit<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO workspace_git_commits
            (tenant_id, workspace_id, commit_id, branch, parent_commit, parents,
             revision, message, author, committer, trailers, created_at)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, to_timestamp($12))
        ON CONFLICT (workspace_id, commit_id) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(commit.commit_id)
    .bind(commit.branch)
    .bind(commit.parent_commit)
    .bind(json!(commit.parents))
    .bind(commit.revision)
    .bind(commit.message)
    .bind(commit.author)
    .bind(commit.committer)
    .bind(json!(commit.trailers))
    .bind(commit.committed_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn set_commit_label_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    branch: &str,
    prefix: &str,
    commit_id: &str,
) -> Result<(), AppError> {
    let label_text = if prefix.is_empty() {
        format!("git:{branch}:{}", short_commit(commit_id))
    } else {
        format!("git:{branch}:{prefix}:{}", short_commit(commit_id))
    };
    let label = clip_chars(&label_text, 200);
    sqlx::query(
        "UPDATE workspace_revisions SET label = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(label)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Validate a git branch name.
///
/// # Errors
///
/// `git_invalid` (400) for an empty/oversized name, whitespace/control characters, path
/// traversal, `..`, `//`, a leading `-`, a trailing `.`/`.lock`, or `@{`/git-special characters.
pub fn validate_branch_name(name: &str) -> Result<(), AppError> {
    let trimmed = name.trim();
    let invalid = trimmed.is_empty()
        || trimmed != name
        || name.len() > MAX_BRANCH_BYTES
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || (name.len() >= 5 && name.as_bytes()[name.len() - 5..].eq_ignore_ascii_case(b".lock"))
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name.contains('\\')
        || name.bytes().any(|byte| {
            byte < 0x20
                || byte == 0x7f
                || matches!(byte, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[')
        });
    if invalid {
        return Err(git_invalid(format!(
            "branch name {name:?} is not a valid git branch name (1..={MAX_BRANCH_BYTES} bytes, no \
             whitespace, '..', leading '-' or git-special characters)"
        )));
    }
    Ok(())
}

/// Validate a commit message.
///
/// # Errors
///
/// `git_invalid` (400) for a blank, oversized or NUL-containing message.
pub fn validate_commit_message(message: &str) -> Result<(), AppError> {
    if message.trim().is_empty() {
        return Err(git_invalid("commit message must not be empty"));
    }
    if message.len() > MAX_COMMIT_MESSAGE_BYTES {
        return Err(git_invalid(format!(
            "commit message is {} bytes, over the {MAX_COMMIT_MESSAGE_BYTES}-byte cap",
            message.len()
        )));
    }
    if message.contains('\0') {
        return Err(git_invalid("commit message must not contain NUL"));
    }
    Ok(())
}

fn validate_person(label: &str, value: Option<&str>) -> Result<(), AppError> {
    let Some(value) = value else {
        return Ok(());
    };
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AUTHOR_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(git_invalid(format!(
            "{label} must be 1..={MAX_AUTHOR_BYTES} non-control characters"
        )));
    }
    Ok(())
}

/// Validate an optional author label.
///
/// # Errors
///
/// `git_invalid` (400) for a blank, oversized or control-character author.
pub fn validate_author(author: Option<&str>) -> Result<(), AppError> {
    validate_person("author", author)
}

/// Validate an optional committer label.
///
/// # Errors
///
/// `git_invalid` (400) for a blank, oversized or control-character committer.
pub fn validate_committer(committer: Option<&str>) -> Result<(), AppError> {
    validate_person("committer", committer)
}

/// Validate explicit commit trailers (`Key: value` lines such as `Signed-off-by: ...`).
///
/// # Errors
///
/// `git_invalid` (400) for too many trailers, a non-`Key: value` shape, a bad key, an empty
/// value or control characters.
pub fn validate_trailers(trailers: &[String]) -> Result<(), AppError> {
    if trailers.len() > MAX_TRAILERS {
        return Err(git_invalid(format!(
            "commit carries {} trailers, over the {MAX_TRAILERS}-trailer cap",
            trailers.len()
        )));
    }
    for trailer in trailers {
        validate_trailer(trailer)?;
    }
    Ok(())
}

fn validate_trailer(trailer: &str) -> Result<(), AppError> {
    let trimmed = trailer.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TRAILER_BYTES
        || trailer.chars().any(char::is_control)
    {
        return Err(git_invalid(format!(
            "trailer {trailer:?} must be 1..={MAX_TRAILER_BYTES} non-control characters"
        )));
    }
    let Some((key, value)) = trimmed.split_once(':') else {
        return Err(git_invalid(format!(
            "trailer {trailer:?} must be a `Key: value` line"
        )));
    };
    let key_ok = !key.is_empty()
        && key.as_bytes()[0].is_ascii_alphabetic()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if !key_ok || value.trim().is_empty() {
        return Err(git_invalid(format!(
            "trailer {trailer:?} must be a `Key: value` line"
        )));
    }
    Ok(())
}

/// Compose a commit message with its explicit trailers appended as a final trailer block.
///
/// # Errors
///
/// `git_invalid` (400) when the message or trailers are invalid or the composed message exceeds
/// the commit-message cap.
pub fn compose_commit_message(message: &str, trailers: &[String]) -> Result<String, AppError> {
    validate_commit_message(message)?;
    validate_trailers(trailers)?;
    if trailers.is_empty() {
        return Ok(message.to_owned());
    }
    let block: Vec<String> = trailers.iter().map(|t| t.trim().to_owned()).collect();
    let block_text = block.join("\n");
    let base = message.trim_end();
    if base.ends_with(&block_text) {
        return Ok(base.to_owned());
    }
    let combined = format!("{base}\n\n{block_text}");
    validate_commit_message(&combined)?;
    Ok(combined)
}

/// Validate a repository `owner/name` shape.
///
/// # Errors
///
/// `git_invalid` (400) for a malformed repository identifier.
pub fn validate_repo(repo: &str) -> Result<(), AppError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(git_invalid(format!(
            "repo {repo:?} must be exactly `owner/name`"
        )));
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
    if repo.len() <= 140 && !repo.contains("..") && owner_ok && name_ok {
        Ok(())
    } else {
        Err(git_invalid(format!(
            "repo {repo:?} is not a valid GitHub owner/name"
        )))
    }
}

/// Validate a source ref string.
///
/// # Errors
///
/// `git_invalid` (400) for an empty/oversized ref or one containing whitespace/control characters.
pub fn validate_ref_name(git_ref: &str) -> Result<(), AppError> {
    if git_ref.is_empty()
        || git_ref.len() > 255
        || git_ref
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(git_invalid(
            "ref must be 1..=255 characters with no whitespace or control characters",
        ));
    }
    Ok(())
}

fn clip_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// Deterministic local commit id for one commit mapping.
#[must_use]
pub fn local_commit_id(
    tenant: &str,
    workspace_id: &str,
    branch: &str,
    parent: Option<&str>,
    revision: i64,
    message: &str,
    author: Option<&str>,
) -> String {
    let payload = format!(
        "coding-git-commit-v1\n{tenant}\n{workspace_id}\n{branch}\n{}\n{revision}\n{message}\n{}",
        parent.unwrap_or(""),
        author.unwrap_or("")
    );
    sha256_hex(payload.as_bytes())
}

/// Deterministic local commit id including every parent, committer and trailer.
#[allow(clippy::too_many_arguments)] // reason: commit identity depends on every recorded field.
#[must_use]
pub fn local_commit_id_v2(
    tenant: &str,
    workspace_id: &str,
    branch: &str,
    parents: &[String],
    revision: i64,
    message: &str,
    author: Option<&str>,
    committer: Option<&str>,
    trailers: &[String],
) -> String {
    let payload = format!(
        "coding-git-commit-v2\n{tenant}\n{workspace_id}\n{branch}\n{}\n{revision}\n{message}\n{}\n{}\n{}",
        parents.join(","),
        author.unwrap_or(""),
        committer.unwrap_or(""),
        trailers.join("\n")
    );
    sha256_hex(payload.as_bytes())
}

/// Return whether a workspace revision row exists.
pub(crate) async fn revision_exists(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<bool, AppError> {
    let row: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .fetch_optional(pool)
    .await?;
    Ok(row.is_some())
}

/// Ensure git state exists for a workspace and return its current branch name.
pub(crate) async fn ensure_state(
    pool: &sqlx::PgPool,
    tenant: &str,
    meta: &WorkspaceMeta,
) -> Result<String, AppError> {
    let workspace_id = meta.id.as_str();
    let (base_repo, base_ref, base_commit) = if meta.base_kind == "git" {
        (
            meta.base_repo.as_deref(),
            meta.base_ref.as_deref(),
            meta.base_commit.as_deref(),
        )
    } else {
        (None, None, None)
    };
    let mut tx = pool.begin().await?;
    sqlx::query(
        r"
        INSERT INTO workspace_git_state (tenant_id, workspace_id, current_branch)
        VALUES ($1, $2::uuid, $3)
        ON CONFLICT (workspace_id) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(DEFAULT_BRANCH)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_git_branches
            (tenant_id, workspace_id, name, base_repo, base_ref, base_commit)
        VALUES ($1, $2::uuid, $3, $4, $5, $6)
        ON CONFLICT (workspace_id, name) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(DEFAULT_BRANCH)
    .bind(base_repo)
    .bind(base_ref)
    .bind(base_commit)
    .execute(&mut *tx)
    .await?;
    let row: (String,) = sqlx::query_as(
        "SELECT current_branch FROM workspace_git_state \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.0)
}

pub(crate) async fn get_branch(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    name: &str,
) -> Result<Option<BranchRow>, AppError> {
    let row: Option<BranchRow> = sqlx::query_as(
        r#"
        SELECT name, head_commit, base_repo, base_ref, base_commit, pushed_commit,
               pushed_revision,
               to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspace_git_branches
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(name)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub(crate) async fn get_commit(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    commit_id: &str,
) -> Result<Option<CommitRow>, AppError> {
    let sql = format!(
        "SELECT {COMMIT_COLUMNS} FROM workspace_git_commits \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3"
    );
    let row: Option<CommitRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(workspace_id)
        .bind(commit_id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

pub(crate) async fn list_branch_names(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r"
        SELECT name FROM workspace_git_branches
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY name ASC LIMIT $3
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(i64::try_from(MAX_BRANCHES_LISTED).unwrap_or(i64::MAX))
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

async fn list_branches(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<BranchRow>, AppError> {
    let rows: Vec<BranchRow> = sqlx::query_as(
        r#"
        SELECT name, head_commit, base_repo, base_ref, base_commit, pushed_commit,
               pushed_revision,
               to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspace_git_branches
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY name ASC LIMIT $3
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(i64::try_from(MAX_BRANCHES_LISTED).unwrap_or(i64::MAX))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub(crate) async fn load_commits(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<BTreeMap<String, CommitRow>, AppError> {
    let sql = format!(
        "SELECT {COMMIT_COLUMNS} FROM workspace_git_commits \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid \
         ORDER BY created_at ASC, commit_id ASC LIMIT $3"
    );
    let rows: Vec<CommitRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(workspace_id)
        .bind(MAX_LOADED_COMMITS)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.commit_id.clone(), row))
        .collect())
}

/// Commits reachable from a branch head through its parents, newest first.
async fn list_commits(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
) -> Result<Vec<CommitRow>, AppError> {
    let branch_row = get_branch(pool, tenant, workspace_id, branch).await?;
    let Some(head) = branch_row.and_then(|row| row.head_commit) else {
        return Ok(Vec::new());
    };
    let commits = load_commits(pool, tenant, workspace_id).await?;
    let mut out = Vec::with_capacity(MAX_STATUS_COMMITS.min(commits.len()));
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut cursor = Some(head);
    while let Some(commit_id) = cursor {
        if out.len() >= MAX_STATUS_COMMITS || !seen.insert(commit_id.clone()) {
            break;
        }
        let Some(row) = commits.get(&commit_id) else {
            break;
        };
        out.push(row.clone());
        cursor = commit_parents(row).into_iter().next();
    }
    Ok(out)
}

pub(crate) fn commit_json(row: &CommitRow) -> Value {
    json!({
        "commit_id": row.commit_id,
        "branch": row.branch,
        "parent_commit": row.parent_commit,
        "parents": commit_parents(row),
        "revision": row.revision,
        "message": row.message,
        "author": row.author,
        "committer": row.committer,
        "trailers": commit_trailers(row),
        "pushed_commit": row.pushed_commit,
        "created_at": row.created_at,
    })
}

async fn working_meta(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<FileMetaRow>, AppError> {
    let rows: Vec<FileMetaRow> = sqlx::query_as(
        r"SELECT path, sha256, mode FROM workspace_files
          WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

async fn revision_meta(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<Vec<FileMetaRow>, AppError> {
    if !revision_exists(pool, tenant, workspace_id, revision).await? {
        return Err(revision_not_found(workspace_id, revision));
    }
    let rows: Vec<FileMetaRow> = sqlx::query_as(
        r"SELECT path, sha256, mode FROM workspace_revision_files
          WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3 ORDER BY path",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// A source of workspace content for read-only comparisons and pushes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TreeSource {
    /// The workspace's current working tree (`workspace_files`).
    Working,
    /// One immutable recorded revision (`workspace_revision_files`).
    Revision(i64),
}

pub(crate) async fn load_tree(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    source: TreeSource,
) -> Result<Tree, AppError> {
    let rows: Vec<TreeRow> = match source {
        TreeSource::Working => {
            sqlx::query_as(
                r"
                SELECT f.path, f.mode, b.bytes
                FROM workspace_files f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid
                ORDER BY f.path
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .fetch_all(pool)
            .await?
        }
        TreeSource::Revision(revision) => {
            if !revision_exists(pool, tenant, workspace_id, revision).await? {
                return Err(revision_not_found(workspace_id, revision));
            }
            sqlx::query_as(
                r"
                SELECT f.path, f.mode, b.bytes
                FROM workspace_revision_files f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision = $3
                ORDER BY f.path
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .bind(revision)
            .fetch_all(pool)
            .await?
        }
    };
    let mut tree = Tree::new();
    for row in rows {
        let Some(bytes) = row.bytes else {
            return Err(workspace_store::blob_missing(workspace_id, None, &row.path));
        };
        let symlink = row.mode == crate::workspace::SYMLINK_MODE;
        let executable = row.mode & 0o111 != 0;
        tree.insert(
            row.path,
            TreeFile {
                data: bytes,
                executable,
                symlink,
            },
        );
    }
    Ok(tree)
}

/// Backfill cached git blob SHA-1s for the blobs one workspace tree references, inside Postgres.
///
/// Rows written before `workspace_blobs.git_sha1` existed are filled once here, by the database
/// (pgcrypto's `digest`), so the bytes never travel to the service; rows that already carry the
/// value are untouched.
async fn backfill_git_blob_shas(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    source: TreeSource,
) -> Result<(), AppError> {
    match source {
        TreeSource::Working => {
            sqlx::query(
                r"
                WITH missing AS (
                    SELECT DISTINCT f.sha256
                    FROM workspace_files f
                    JOIN workspace_blobs b
                      ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                    WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid
                      AND b.git_sha1 IS NULL
                )
                UPDATE workspace_blobs b
                SET git_sha1 = coding_git_blob_sha1(b.bytes)
                FROM missing m
                WHERE b.tenant_id = $1 AND b.sha256 = m.sha256
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .execute(pool)
            .await?;
        }
        TreeSource::Revision(revision) => {
            sqlx::query(
                r"
                WITH missing AS (
                    SELECT DISTINCT f.sha256
                    FROM workspace_revision_files f
                    JOIN workspace_blobs b
                      ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                    WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid
                      AND f.revision = $3 AND b.git_sha1 IS NULL
                )
                UPDATE workspace_blobs b
                SET git_sha1 = coding_git_blob_sha1(b.bytes)
                FROM missing m
                WHERE b.tenant_id = $1 AND b.sha256 = m.sha256
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .bind(revision)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// List one workspace tree as metadata only: path, stored mode, sha256, size and the git blob
/// SHA-1 of the content, sorted by path — no blob payloads are transferred to the service.
///
/// The git blob SHA-1 (`sha1("blob <len>\0" || content)`) is cached on
/// `workspace_blobs.git_sha1`; a missing value is computed once in Postgres and stored before
/// the listing is read.
///
/// # Errors
///
/// `revision_not_found` (404) for an unknown revision, `workspace_blob_missing` (409) when a
/// file references a blob absent from `workspace_blobs`, or `AppError::Database`.
pub(crate) async fn load_tree_meta(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    source: TreeSource,
) -> Result<Vec<TreeMetaRow>, AppError> {
    if let TreeSource::Revision(revision) = source
        && !revision_exists(pool, tenant, workspace_id, revision).await?
    {
        return Err(revision_not_found(workspace_id, revision));
    }
    backfill_git_blob_shas(pool, tenant, workspace_id, source).await?;
    let raw: Vec<TreeMetaRaw> = match source {
        TreeSource::Working => {
            sqlx::query_as(
                r"
                SELECT f.path, f.mode, f.sha256, f.size,
                       COALESCE(b.git_sha1, coding_git_blob_sha1(b.bytes)) AS git_sha1
                FROM workspace_files f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid
                ORDER BY f.path
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .fetch_all(pool)
            .await?
        }
        TreeSource::Revision(revision) => {
            sqlx::query_as(
                r"
                SELECT f.path, f.mode, f.sha256, f.size,
                       COALESCE(b.git_sha1, coding_git_blob_sha1(b.bytes)) AS git_sha1
                FROM workspace_revision_files f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision = $3
                ORDER BY f.path
                ",
            )
            .bind(tenant)
            .bind(workspace_id)
            .bind(revision)
            .fetch_all(pool)
            .await?
        }
    };
    let mut out = Vec::with_capacity(raw.len());
    for row in raw {
        let Some(git_sha1) = row.git_sha1 else {
            return Err(workspace_store::blob_missing(
                workspace_id,
                Some(&row.sha256),
                &row.path,
            ));
        };
        out.push(TreeMetaRow {
            path: row.path,
            mode: row.mode,
            sha256: row.sha256,
            size: row.size,
            git_sha1,
        });
    }
    Ok(out)
}

/// Canonical git tree SHA-1 and flat `(path, git mode, git blob SHA-1)` entries for a
/// metadata-listed tree. No blob content is read or hashed.
///
/// # Errors
///
/// `AppError::Unavailable` when a git blob SHA-1 is not 40 hex characters, or
/// `workspace_invalid` when the tree repeats a path component.
pub(crate) fn git_tree_entries_from_meta(
    rows: &[TreeMetaRow],
) -> Result<(String, Vec<GitTreeFile>), AppError> {
    let files: Vec<GitTreeFile> = rows
        .iter()
        .map(|row| (row.path.clone(), row.git_mode(), row.git_sha1.clone()))
        .collect();
    let tree_sha = git_checkout::tree_sha_from_entries(&files)?;
    Ok((tree_sha, files))
}

/// Load one content-addressed blob's bytes by its sha256; `None` when the tenant has no such
/// blob. Push uses this only for the files whose content must be uploaded.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub(crate) async fn load_blob(
    pool: &sqlx::PgPool,
    tenant: &str,
    sha256: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let row: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
            .bind(tenant)
            .bind(sha256)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(bytes,)| bytes))
}

/// Unix-seconds database clock for a new commit timestamp.
pub(crate) async fn now_epoch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<i64, AppError> {
    let (now,): (i64,) = sqlx::query_as("SELECT floor(extract(epoch from now()))::bigint")
        .fetch_one(&mut **tx)
        .await?;
    Ok(now)
}

/// Canonical git tree SHA-1 for one workspace revision, hashed from metadata only.
async fn tree_sha_at_revision(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<String, AppError> {
    let meta = load_tree_meta(pool, tenant, workspace_id, TreeSource::Revision(revision)).await?;
    let (tree_sha, _) = git_tree_entries_from_meta(&meta)?;
    Ok(tree_sha)
}

/// Materialise the workspace's current branch commit graph for the dev-container checkout.
///
/// Returns commits parents-first; a branch with no workspace commit yields an empty list (the
/// checkout then falls back to its base commit or synthetic workspace-revision commit).
///
/// # Errors
///
/// `AppError::Database`, or `409 workspace_blob_missing` when a commit revision tree references a
/// blob absent from `workspace_blobs`.
pub(crate) async fn checkout_commits(
    pool: &sqlx::PgPool,
    tenant: &str,
    meta: &WorkspaceMeta,
) -> Result<Vec<crate::dev_container::git_checkout::CheckoutCommit>, AppError> {
    let current_branch = ensure_state(pool, tenant, meta).await?;
    let Some(branch) = get_branch(pool, tenant, &meta.id, &current_branch).await? else {
        return Ok(Vec::new());
    };
    let Some(head) = branch.head_commit else {
        return Ok(Vec::new());
    };
    let commits = load_commits(pool, tenant, &meta.id).await?;
    let ordered = commit_chain(&commits, &head, MAX_CHECKOUT_COMMITS);
    let mut trees: BTreeMap<i64, Tree> = BTreeMap::new();
    let mut out = Vec::with_capacity(ordered.len());
    for row in ordered {
        let tree = if let Some(tree) = trees.get(&row.revision) {
            tree.clone()
        } else {
            let loaded =
                load_tree(pool, tenant, &meta.id, TreeSource::Revision(row.revision)).await?;
            trees.insert(row.revision, loaded.clone());
            loaded
        };
        out.push(crate::dev_container::git_checkout::CheckoutCommit {
            commit_id: row.commit_id.clone(),
            tree,
            parents: commit_parents(&row),
            message: row.message.clone(),
            author: row.author.clone(),
            committer: row.committer.clone(),
            timestamp: row.created_at_epoch,
        });
    }
    Ok(out)
}

/// Commits reachable from `head` through parents, parents-first, bounded by `limit`.
pub(crate) fn commit_chain(
    commits: &BTreeMap<String, CommitRow>,
    head: &str,
    limit: usize,
) -> Vec<CommitRow> {
    let mut ordered: Vec<CommitRow> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    collect_commit_postorder(commits, head, limit, &mut visited, &mut ordered);
    ordered
}

fn collect_commit_postorder(
    commits: &BTreeMap<String, CommitRow>,
    commit_id: &str,
    limit: usize,
    visited: &mut BTreeSet<String>,
    ordered: &mut Vec<CommitRow>,
) {
    if ordered.len() >= limit || !visited.insert(commit_id.to_owned()) {
        return;
    }
    let Some(row) = commits.get(commit_id) else {
        return;
    };
    for parent in commit_parents(row) {
        if commits.contains_key(&parent) {
            collect_commit_postorder(commits, &parent, limit, visited, ordered);
        }
    }
    ordered.push(row.clone());
}

async fn lock_blobs_shared_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(BLOB_GC_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn roots_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<WorkspaceRoot>, AppError> {
    let rows: Vec<WorkspaceRoot> = sqlx::query_as(
        "SELECT root, origin_kind, origin_repo, origin_ref, origin_commit, read_only \
         FROM workspace_roots \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY root",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

fn validate_tree_for_write(tree: &Tree, roots: &[WorkspaceRoot]) -> Result<(), AppError> {
    if tree.len() > crate::workspace::MAX_WORKSPACE_FILES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the merged tree carries {} files, over the {}-file cap",
                tree.len(),
                crate::workspace::MAX_WORKSPACE_FILES
            ),
        ));
    }
    let mut total: u64 = 0;
    for (path, file) in tree {
        validate_path(path).map_err(|error| ws_error(&error))?;
        workspace_store::check_writable(roots, path).map_err(|error| ws_error(&error))?;
        let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
        if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                format!(
                    "{path}: {size} bytes is over the {}-byte file cap",
                    crate::workspace::MAX_WORKSPACE_FILE_BYTES
                ),
            ));
        }
        total = total.saturating_add(size);
    }
    if total > crate::workspace::MAX_WORKSPACE_BYTES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the merged tree carries {total} bytes, over the {}-byte cap",
                crate::workspace::MAX_WORKSPACE_BYTES
            ),
        ));
    }
    Ok(())
}

/// Replace the workspace working tree with `tree`, record a new immutable revision and advance
/// the workspace revision. Returns `(new_revision, previous_revision)`.
#[allow(clippy::too_many_lines)] // reason: one transaction replacing the tree and recording its manifest.
async fn materialize_tree_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    tree: &Tree,
    cause: &str,
    expected_revision: Option<i64>,
) -> Result<(i64, i64), AppError> {
    let roots = roots_tx(tx, tenant, workspace_id).await?;
    validate_tree_for_write(tree, &roots)?;
    lock_blobs_shared_tx(tx).await?;
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((previous_revision,)) = locked else {
        return Err(workspace_not_found(workspace_id));
    };
    if let Some(expected) = expected_revision
        && expected != previous_revision
    {
        return Err(revision_conflict(workspace_id, previous_revision, expected));
    }
    let current: Vec<FileMetaRow> = sqlx::query_as(
        "SELECT path, sha256, mode FROM workspace_files \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    let current_by_path: BTreeMap<&str, (&str, i32)> = current
        .iter()
        .map(|row| (row.path.as_str(), (row.sha256.as_str(), row.mode)))
        .collect();
    let mut deletes: Vec<String> = current
        .iter()
        .filter(|row| !tree.contains_key(&row.path))
        .map(|row| row.path.clone())
        .collect();
    deletes.sort();

    let mut blob_shas: Vec<String> = Vec::new();
    let mut blob_bytes: Vec<Vec<u8>> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut shas: Vec<String> = Vec::new();
    let mut sizes: Vec<i64> = Vec::new();
    let mut modes: Vec<i32> = Vec::new();
    let mut binaries: Vec<bool> = Vec::new();
    for (path, file) in tree {
        let sha = sha256_hex(&file.data);
        let mode = tree_file_mode(file);
        if let Some((old_sha, old_mode)) = current_by_path.get(path.as_str())
            && *old_sha == sha.as_str()
            && *old_mode == mode
        {
            continue;
        }
        if !blob_shas.iter().any(|known| known == &sha) {
            blob_shas.push(sha.clone());
            blob_bytes.push(file.data.clone());
        }
        paths.push(path.clone());
        shas.push(sha);
        sizes.push(i64::try_from(file.data.len()).unwrap_or(i64::MAX));
        modes.push(mode);
        binaries.push(tree_file_binary(file));
    }
    if !blob_shas.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_blobs (tenant_id, sha256, bytes)
            SELECT $1, t.sha256, t.bytes
            FROM unnest($2::text[], $3::bytea[]) AS t(sha256, bytes)
            ON CONFLICT (tenant_id, sha256) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(&blob_shas)
        .bind(&blob_bytes)
        .execute(&mut **tx)
        .await?;
    }
    if !deletes.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_files \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(&deletes)
        .execute(&mut **tx)
        .await?;
    }
    if !paths.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut **tx)
        .await?;
    }
    let (revision,): (i64,) = sqlx::query_as(
        "UPDATE workspaces SET revision = revision + 1, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1 RETURNING revision",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause) \
         VALUES ($1, $2::uuid, $3, $4)",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(cause)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_revision_files
            (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
        SELECT tenant_id, workspace_id, $3, path, sha256, size, mode, is_binary
        FROM workspace_files
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut **tx)
    .await?;
    Ok((revision, previous_revision))
}

/// Base metadata recorded when a fetched tree is snapshotted without moving the working tree.
pub(crate) struct SnapshotBase<'a> {
    pub(crate) repo: &'a str,
    pub(crate) git_ref: Option<&'a str>,
    pub(crate) commit: &'a str,
    pub(crate) entries: &'a [String],
}

/// Snapshot a fetched tree as an immutable revision without touching the working tree.
///
/// The returned revision holds the fetched tree; the workspace's current revision is advanced to
/// a second snapshot of the unchanged working tree, preserving the invariant that the current
/// workspace revision matches `workspace_files`.
#[allow(clippy::too_many_lines)] // reason: one transaction allocating two revisions and the base record.
pub(crate) async fn snapshot_tree(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    expected_revision: Option<i64>,
    tree: &Tree,
    base: SnapshotBase<'_>,
) -> Result<i64, AppError> {
    let mut tx = pool.begin().await?;
    let roots = roots_tx(&mut tx, tenant, workspace_id).await?;
    validate_tree_for_write(tree, &roots)?;
    lock_blobs_shared_tx(&mut tx).await?;
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((current_revision,)) = locked else {
        return Err(workspace_not_found(workspace_id));
    };
    if let Some(expected) = expected_revision
        && expected != current_revision
    {
        return Err(revision_conflict(workspace_id, current_revision, expected));
    }
    let mut blob_shas: Vec<String> = Vec::new();
    let mut blob_bytes: Vec<Vec<u8>> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut shas: Vec<String> = Vec::new();
    let mut sizes: Vec<i64> = Vec::new();
    let mut modes: Vec<i32> = Vec::new();
    let mut binaries: Vec<bool> = Vec::new();
    for (path, file) in tree {
        let sha = sha256_hex(&file.data);
        if !blob_shas.iter().any(|known| known == &sha) {
            blob_shas.push(sha.clone());
            blob_bytes.push(file.data.clone());
        }
        paths.push(path.clone());
        shas.push(sha);
        sizes.push(i64::try_from(file.data.len()).unwrap_or(i64::MAX));
        modes.push(tree_file_mode(file));
        binaries.push(tree_file_binary(file));
    }
    if !blob_shas.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_blobs (tenant_id, sha256, bytes)
            SELECT $1, t.sha256, t.bytes
            FROM unnest($2::text[], $3::bytea[]) AS t(sha256, bytes)
            ON CONFLICT (tenant_id, sha256) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(&blob_shas)
        .bind(&blob_bytes)
        .execute(&mut *tx)
        .await?;
    }
    let tree_revision = current_revision + 1;
    sqlx::query(
        "INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause) \
         VALUES ($1, $2::uuid, $3, 'snapshot')",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(tree_revision)
    .execute(&mut *tx)
    .await?;
    if !paths.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_revision_files
                (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, $3::bigint, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($4::text[], $5::text[], $6::bigint[], $7::integer[], $8::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(tree_revision)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
    }
    let working_revision = tree_revision + 1;
    sqlx::query(
        "INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause) \
         VALUES ($1, $2::uuid, $3, 'snapshot')",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(working_revision)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_revision_files
            (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
        SELECT tenant_id, workspace_id, $3, path, sha256, size, mode, is_binary
        FROM workspace_files
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(working_revision)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE workspaces SET revision = $3, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(working_revision)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_bases (tenant_id, workspace_id, repo, root, git_ref, commit)
        VALUES ($1, $2::uuid, $3, '', $4, $5)
        ON CONFLICT (workspace_id, repo, root) DO UPDATE
          SET git_ref = EXCLUDED.git_ref, commit = EXCLUDED.commit, created_at = now()
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(base.repo)
    .bind(base.git_ref)
    .bind(base.commit)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM workspace_base_entries \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = ''",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(base.repo)
    .execute(&mut *tx)
    .await?;
    if !base.entries.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_base_entries (tenant_id, workspace_id, repo, root, path)
            SELECT $1, $2::uuid, $3, '', p
            FROM unnest($4::text[]) AS p
            ON CONFLICT (workspace_id, repo, root, path) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(base.repo)
        .bind(base.entries)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(tree_revision)
}

/// The bounded working-tree delta between two file-meta sets.
struct MetaDelta {
    added: Vec<String>,
    modified: Vec<String>,
    removed: Vec<String>,
    total: usize,
    truncated: bool,
}

fn meta_delta(reference: &[FileMetaRow], current: &[FileMetaRow]) -> MetaDelta {
    let ref_map: BTreeMap<&str, (&str, i32)> = reference
        .iter()
        .map(|row| (row.path.as_str(), (row.sha256.as_str(), row.mode)))
        .collect();
    let cur_map: BTreeMap<&str, (&str, i32)> = current
        .iter()
        .map(|row| (row.path.as_str(), (row.sha256.as_str(), row.mode)))
        .collect();
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();
    let mut total = 0usize;
    let paths: BTreeSet<&str> = ref_map.keys().chain(cur_map.keys()).copied().collect();
    for path in paths {
        let differs = match (ref_map.get(path), cur_map.get(path)) {
            (None, Some(_)) => {
                total += 1;
                if added.len() < MAX_LISTED_PATHS {
                    added.push(path.to_owned());
                }
                continue;
            }
            (Some(_), None) => {
                total += 1;
                if removed.len() < MAX_LISTED_PATHS {
                    removed.push(path.to_owned());
                }
                continue;
            }
            (Some(left), Some(right)) => left != right,
            (None, None) => false,
        };
        if differs {
            total += 1;
            if modified.len() < MAX_LISTED_PATHS {
                modified.push(path.to_owned());
            }
        }
    }
    added.sort();
    modified.sort();
    removed.sort();
    let truncated = added.len() + modified.len() + removed.len() < total;
    MetaDelta {
        added,
        modified,
        removed,
        total,
        truncated,
    }
}

/// Whether the workspace's current working tree differs from the tree at `revision`.
pub(crate) async fn working_differs_from_revision(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<bool, AppError> {
    let working = working_meta(pool, tenant, workspace_id).await?;
    let reference = revision_meta(pool, tenant, workspace_id, revision).await?;
    Ok(meta_delta(&reference, &working).total > 0)
}

/// Validate an optional expected revision against the workspace's current revision.
pub(crate) fn check_expected(meta: &WorkspaceMeta, expected: Option<i64>) -> Result<(), AppError> {
    if let Some(expected) = expected
        && expected != meta.revision
    {
        return Err(revision_conflict(&meta.id, meta.revision, expected));
    }
    Ok(())
}

pub(crate) fn branch_json(branch: &BranchRow, head: Option<&CommitRow>, dirty: bool) -> Value {
    let pushed = branch.pushed_commit.is_some()
        && head.is_some_and(|commit| Some(commit.revision) == branch.pushed_revision);
    json!({
        "name": branch.name,
        "head_commit": branch.head_commit,
        "head_revision": head.map(|commit| commit.revision),
        "base_repo": branch.base_repo,
        "base_ref": branch.base_ref,
        "base_commit": branch.base_commit,
        "pushed_commit": branch.pushed_commit,
        "pushed_revision": branch.pushed_revision,
        "pushed_at": branch.pushed_at,
        "pushed": pushed,
        "needs_push": head.is_some() && !pushed,
        "dirty": dirty,
        "created_at": branch.created_at,
        "updated_at": branch.updated_at,
    })
}

async fn branch_head(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &BranchRow,
) -> Result<Option<CommitRow>, AppError> {
    match branch.head_commit.as_deref() {
        Some(commit_id) => get_commit(pool, tenant, workspace_id, commit_id).await,
        None => Ok(None),
    }
}

async fn dirty_for_branch(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &BranchRow,
    working: &[FileMetaRow],
) -> Result<bool, AppError> {
    let reference = match &branch.head_commit {
        Some(commit_id) => {
            let Some(commit) = get_commit(pool, tenant, workspace_id, commit_id).await? else {
                return Ok(true);
            };
            revision_meta(pool, tenant, workspace_id, commit.revision).await?
        }
        None => revision_meta(pool, tenant, workspace_id, 0)
            .await
            .unwrap_or_default(),
    };
    Ok(meta_delta(&reference, working).total > 0)
}

/// `POST /api/git/status`: branch, head, working-tree dirtiness, remote base and push state.
///
/// # Errors
///
/// `workspace_not_found` (404), `branch_not_found` (404), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow over the git metadata tables.
pub async fn status(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitStatusRequest,
) -> Result<Value, AppError> {
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = match req.branch.as_deref() {
        Some(name) => {
            validate_branch_name(name)?;
            name.to_owned()
        }
        None => current_branch.clone(),
    };
    let branch = get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .ok_or_else(|| branch_not_found(&branch_name))?;
    let head = branch_head(pool, tenant, &meta.id, &branch).await?;
    let working = working_meta(pool, tenant, &meta.id).await?;
    let reference = match &head {
        Some(commit) => revision_meta(pool, tenant, &meta.id, commit.revision).await?,
        None => revision_meta(pool, tenant, &meta.id, 0)
            .await
            .unwrap_or_default(),
    };
    let delta = meta_delta(&reference, &working);
    let dirty = delta.total > 0;
    let branches = list_branch_names(pool, tenant, &meta.id).await?;
    let commits = list_commits(pool, tenant, &meta.id, &branch_name).await?;
    let base = branch.base_repo.as_ref().map(|repo| {
        json!({
            "repo": repo,
            "ref": branch.base_ref,
            "commit": branch.base_commit,
        })
    });
    let working_tree = json!({
        "added": delta.added,
        "modified": delta.modified,
        "removed": delta.removed,
        "files_changed": delta.total,
        "truncated": delta.truncated,
    });
    let branch_info = branch_json(&branch, head.as_ref(), dirty);
    let pushed = branch_info
        .get("pushed")
        .cloned()
        .unwrap_or(Value::Bool(false));
    let operation = operation_status(pool, tenant, &meta.id).await?;
    Ok(json!({
        "workspace_id": meta.id,
        "revision": meta.revision,
        "current_branch": current_branch,
        "branch": branch_info,
        "branches": branches,
        "head": head.as_ref().map(commit_json),
        "base": base,
        "dirty": dirty,
        "working_tree": working_tree,
        "pushed": pushed,
        "operation": operation,
        "commits": commits.iter().map(commit_json).collect::<Vec<_>>(),
    }))
}

/// `POST /api/git/diff`: compare branch/revisions/working tree.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `branch_not_found` (404),
/// `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow over the git metadata tables.
pub async fn diff(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitDiffRequest,
) -> Result<Value, AppError> {
    for path in &req.paths {
        validate_path(path).map_err(|error| {
            AppError::coded(StatusCode::BAD_REQUEST, "path_invalid", error.to_string())
        })?;
    }
    let filter: Option<BTreeSet<String>> = if req.paths.is_empty() {
        None
    } else {
        Some(req.paths.iter().cloned().collect())
    };
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = match req.branch.as_deref() {
        Some(name) => {
            validate_branch_name(name)?;
            name.to_owned()
        }
        None => current_branch,
    };
    let branch = get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .ok_or_else(|| branch_not_found(&branch_name))?;
    let head = branch_head(pool, tenant, &meta.id, &branch).await?;
    let mode = req.mode.as_deref().unwrap_or("working");
    let (from_revision, to_revision, base_tree, head_tree) = match mode {
        "working" => {
            let from = head.as_ref().map_or(0, |commit| commit.revision);
            let base_tree = load_tree(pool, tenant, &meta.id, TreeSource::Revision(from)).await?;
            let head_tree = load_tree(pool, tenant, &meta.id, TreeSource::Working).await?;
            (Some(from), Some(meta.revision), base_tree, head_tree)
        }
        "base" => {
            let base_tree = load_tree(pool, tenant, &meta.id, TreeSource::Revision(0)).await?;
            let head_tree = load_tree(pool, tenant, &meta.id, TreeSource::Working).await?;
            (Some(0), Some(meta.revision), base_tree, head_tree)
        }
        "revisions" => {
            let from = req.from_revision.unwrap_or(0);
            let to = req.to_revision.unwrap_or(meta.revision);
            if from < 0 || to < 0 {
                return Err(git_invalid("revision numbers must be >= 0"));
            }
            let base_tree = load_tree(pool, tenant, &meta.id, TreeSource::Revision(from)).await?;
            let head_tree = load_tree(pool, tenant, &meta.id, TreeSource::Revision(to)).await?;
            (Some(from), Some(to), base_tree, head_tree)
        }
        other => {
            return Err(git_invalid(format!(
                "mode {other:?} must be working, base or revisions"
            )));
        }
    };
    let base_bytes: BTreeMap<String, Vec<u8>> = base_tree
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let head_bytes: BTreeMap<String, Vec<u8>> = head_tree
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let summary: DiffSummary = diff_trees(&base_bytes, &head_bytes, filter.as_ref());
    let summary = serde_json::to_value(&summary)
        .map_err(|_| AppError::Unavailable("diff summary could not be serialised".to_owned()))?;
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "mode": mode,
        "from_revision": from_revision,
        "to_revision": to_revision,
        "head_commit": head.as_ref().map(commit_json),
        "base_repo": branch.base_repo,
        "base_ref": branch.base_ref,
        "base_commit": branch.base_commit,
        "summary": summary,
    }))
}

/// `POST /api/git/commit`: advance a branch to a local commit mapped to a workspace revision.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `branch_not_found` (404),
/// `revision_conflict` (409), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow over the git metadata tables.
pub async fn commit(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitCommitRequest,
) -> Result<Value, AppError> {
    let committed_message = compose_commit_message(&req.message, &req.trailers)?;
    validate_author(req.author.as_deref())?;
    validate_committer(req.committer.as_deref())?;
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    if let Some(revision) = req.revision
        && revision < 0
    {
        return Err(git_invalid("revision must be >= 0"));
    }
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or(current_branch);
    ensure_no_operation(pool, tenant, &meta.id).await?;

    let mut tx = pool.begin().await?;
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(&meta.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((current_revision,)) = locked else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {}", meta.id),
        ));
    };
    check_expected(
        &WorkspaceMeta {
            revision: current_revision,
            ..meta.clone()
        },
        req.expected_revision,
    )?;
    let branch: Option<BranchRow> = sqlx::query_as(
        r#"
        SELECT name, head_commit, base_repo, base_ref, base_commit, pushed_commit,
               pushed_revision,
               to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspace_git_branches
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
        FOR UPDATE
        "#,
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&branch_name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(branch) = branch else {
        return Err(branch_not_found(&branch_name));
    };
    let revision = req.revision.unwrap_or(current_revision);
    let exists: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(revision)
    .fetch_optional(&mut *tx)
    .await?;
    if exists.is_none() {
        return Err(revision_not_found(&meta.id, revision));
    }
    let mut parents: Vec<String> = branch.head_commit.clone().into_iter().collect();
    if parents.is_empty()
        && let Some(base) = branch.base_commit.as_deref()
        && base.len() == 40
        && base.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        parents.push(base.to_owned());
    }
    let committer = req.committer.clone();
    let tree_sha = tree_sha_at_revision(pool, tenant, &meta.id, revision).await?;
    let committed_at = now_epoch_tx(&mut tx).await?;
    let commit_id = crate::dev_container::git_checkout::build_commit(
        &tree_sha,
        &parents,
        &committed_message,
        req.author.as_deref(),
        committer.as_deref(),
        committed_at,
    )?
    .sha;
    set_commit_label_tx(
        &mut tx,
        tenant,
        &meta.id,
        revision,
        &branch_name,
        "",
        &commit_id,
    )
    .await?;
    insert_commit_tx(
        &mut tx,
        tenant,
        &meta.id,
        NewCommit {
            commit_id: &commit_id,
            branch: &branch_name,
            parent_commit: parents.first().map(String::as_str),
            parents: &parents,
            revision,
            message: &committed_message,
            author: req.author.as_deref(),
            committer: committer.as_deref(),
            trailers: &req.trailers,
            committed_at,
        },
    )
    .await?;
    sqlx::query(
        "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&branch_name)
    .bind(&commit_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let status_value = status(
        pool,
        tenant,
        &GitStatusRequest {
            workspace_id: meta.id.clone(),
            branch: Some(branch_name.clone()),
        },
    )
    .await?;
    let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
        .await?
        .map(|row| commit_json(&row));
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "commit": commit_value,
        "revision": revision,
        "status": status_value,
        "pushed": false,
    }))
}

/// `POST /api/git/restore`: restore the workspace tree to a recorded revision.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `revision_conflict` (409),
/// `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow over the git metadata tables.
pub async fn restore(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitRestoreRequest,
) -> Result<Value, AppError> {
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    if req.revision < 0 {
        return Err(git_invalid("revision must be >= 0"));
    }
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let outcome = workspace_store::restore(
        pool,
        tenant,
        &meta.id,
        req.expected_revision,
        Some(req.revision),
        None,
    )
    .await?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or(current_branch);
    if get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .is_none()
    {
        return Err(branch_not_found(&branch_name));
    }
    let status_value = status(
        pool,
        tenant,
        &GitStatusRequest {
            workspace_id: meta.id.clone(),
            branch: Some(branch_name.clone()),
        },
    )
    .await?;
    let outcome_value = serde_json::to_value(&outcome)
        .map_err(|_| AppError::Unavailable("restore result could not be serialised".to_owned()))?;
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "target_revision": req.revision,
        "result": outcome_value,
        "status": status_value,
    }))
}

/// `POST /api/git/branch`: create, list or switch workspace branches.
///
/// # Errors
///
/// `workspace_not_found` (404), `branch_not_found` (404), `branch_exists` (409),
/// `revision_conflict` (409), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow over the git metadata tables.
pub async fn branch(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitBranchRequest,
) -> Result<Value, AppError> {
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    match req.operation.as_str() {
        "list" => {
            let working = working_meta(pool, tenant, &meta.id).await?;
            let rows = list_branches(pool, tenant, &meta.id).await?;
            let mut branches = Vec::with_capacity(rows.len());
            for row in &rows {
                let head = branch_head(pool, tenant, &meta.id, row).await?;
                let dirty = dirty_for_branch(pool, tenant, &meta.id, row, &working).await?;
                branches.push(branch_json(row, head.as_ref(), dirty));
            }
            Ok(json!({
                "workspace_id": meta.id,
                "current_branch": current_branch,
                "branches": branches,
            }))
        }
        "create" => {
            check_expected(&meta, req.expected_revision)?;
            let Some(name) = req.name.as_deref() else {
                return Err(git_invalid("branch create requires name"));
            };
            validate_branch_name(name)?;
            if name == current_branch.as_str() && req.from.is_none() {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "branch_exists",
                    format!("branch {name:?} already exists in this workspace"),
                ));
            }
            let mut tx = pool.begin().await?;
            let existing: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM workspace_git_branches \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3 FOR UPDATE",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?;
            if existing.is_some() {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "branch_exists",
                    format!("branch {name:?} already exists in this workspace"),
                ));
            }
            let source = if let Some(from) = req.from.as_deref() {
                validate_branch_name(from)?;
                if let Some(row) = sqlx::query_as::<_, BranchRow>(
                    r#"
                    SELECT name, head_commit, base_repo, base_ref, base_commit, pushed_commit,
                           pushed_revision,
                           to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                           to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
                    FROM workspace_git_branches
                    WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
                    "#,
                )
                    .bind(tenant)
                    .bind(&meta.id)
                    .bind(from)
                    .fetch_optional(&mut *tx)
                    .await? { row } else {
                    let commit_sql = format!(
                        "SELECT {COMMIT_COLUMNS} FROM workspace_git_commits \
                         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3"
                    );
                    let commit: Option<CommitRow> = sqlx::query_as(sqlx::AssertSqlSafe(commit_sql))
                            .bind(tenant)
                            .bind(&meta.id)
                            .bind(from)
                            .fetch_optional(&mut *tx)
                            .await?;
                    let Some(commit) = commit else {
                        return Err(branch_not_found(from));
                    };
                    let commit_branch = sqlx::query_as::<_, BranchRow>(
                        r#"
                        SELECT name, head_commit, base_repo, base_ref, base_commit,
                               pushed_commit, pushed_revision,
                               to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
                               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
                        FROM workspace_git_branches
                        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
                        "#,
                    )
                    .bind(tenant)
                    .bind(&meta.id)
                    .bind(&commit.branch)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let mut row = commit_branch.unwrap_or_else(|| BranchRow {
                        name: from.to_owned(),
                        head_commit: None,
                        base_repo: None,
                        base_ref: None,
                        base_commit: None,
                        pushed_commit: None,
                        pushed_revision: None,
                        pushed_at: None,
                        created_at: String::new(),
                        updated_at: String::new(),
                    });
                    row.head_commit = Some(commit.commit_id);
                    row
                }
            } else {
                sqlx::query_as::<_, BranchRow>(
                    r#"
                    SELECT name, head_commit, base_repo, base_ref, base_commit, pushed_commit,
                           pushed_revision,
                           to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                           to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
                    FROM workspace_git_branches
                    WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
                    "#,
                )
                    .bind(tenant)
                    .bind(&meta.id)
                    .bind(&current_branch)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| branch_not_found(&current_branch))?
            };
            sqlx::query(
                r"
                INSERT INTO workspace_git_branches
                    (tenant_id, workspace_id, name, head_commit, base_repo, base_ref, base_commit)
                VALUES ($1, $2::uuid, $3, $4, $5, $6, $7)
                ",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(name)
            .bind(source.head_commit.as_deref())
            .bind(source.base_repo.as_deref())
            .bind(source.base_ref.as_deref())
            .bind(source.base_commit.as_deref())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let created = get_branch(pool, tenant, &meta.id, name)
                .await?
                .ok_or_else(|| branch_not_found(name))?;
            let head = branch_head(pool, tenant, &meta.id, &created).await?;
            Ok(json!({
                "workspace_id": meta.id,
                "operation": "create",
                "current_branch": current_branch,
                "branch": branch_json(&created, head.as_ref(), head.is_none()),
            }))
        }
        "switch" => {
            check_expected(&meta, req.expected_revision)?;
            let Some(name) = req.name.as_deref() else {
                return Err(git_invalid("branch switch requires name"));
            };
            validate_branch_name(name)?;
            ensure_no_operation(pool, tenant, &meta.id).await?;
            let branch = get_branch(pool, tenant, &meta.id, name)
                .await?
                .ok_or_else(|| branch_not_found(name))?;
            let mut tx = pool.begin().await?;
            sqlx::query(
                "UPDATE workspace_git_state SET current_branch = $3, updated_at = now() \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let head = branch_head(pool, tenant, &meta.id, &branch).await?;
            let working = working_meta(pool, tenant, &meta.id).await?;
            let dirty = dirty_for_branch(pool, tenant, &meta.id, &branch, &working).await?;
            Ok(json!({
                "workspace_id": meta.id,
                "operation": "switch",
                "current_branch": name,
                "branch": branch_json(&branch, head.as_ref(), dirty),
            }))
        }
        "delete" => {
            check_expected(&meta, req.expected_revision)?;
            let Some(name) = req.name.as_deref() else {
                return Err(git_invalid("branch delete requires name"));
            };
            validate_branch_name(name)?;
            if name == current_branch.as_str() {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "branch_is_current",
                    format!("branch {name:?} is the current branch and cannot be deleted"),
                ));
            }
            if let Some(state) = load_operation(pool, tenant, &meta.id).await?
                && state.branch() == name
            {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "operation_in_progress",
                    format!(
                        "branch {name:?} has a git {} in progress; continue or abort it first",
                        state.kind()
                    ),
                ));
            }
            let mut tx = pool.begin().await?;
            let deleted = sqlx::query(
                "DELETE FROM workspace_git_branches \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
            if deleted.rows_affected() == 0 {
                return Err(branch_not_found(name));
            }
            tx.commit().await?;
            let branches = list_branch_names(pool, tenant, &meta.id).await?;
            Ok(json!({
                "workspace_id": meta.id,
                "operation": "delete",
                "current_branch": current_branch,
                "deleted": name,
                "branches": branches,
            }))
        }
        other => Err(git_invalid(format!(
            "branch operation {other:?} must be create, list, switch or delete"
        ))),
    }
}

async fn load_tree_optional(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<Tree, AppError> {
    if revision == 0 && !revision_exists(pool, tenant, workspace_id, 0).await? {
        return Ok(Tree::new());
    }
    load_tree(pool, tenant, workspace_id, TreeSource::Revision(revision)).await
}

async fn resolve_ref(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    spec: &str,
) -> Result<(String, Option<String>), AppError> {
    if validate_branch_name(spec).is_ok()
        && let Some(branch) = get_branch(pool, tenant, workspace_id, spec).await?
    {
        return match branch.head_commit {
            Some(commit) => Ok((commit, Some(spec.to_owned()))),
            None => Err(AppError::coded(
                StatusCode::CONFLICT,
                "branch_unborn",
                format!("branch {spec:?} has no local commit"),
            )),
        };
    }
    if let Some(commit) = get_commit(pool, tenant, workspace_id, spec).await? {
        return Ok((commit.commit_id, None));
    }
    Err(branch_not_found(spec))
}

fn commit_ancestors(commits: &BTreeMap<String, CommitRow>, start: &str) -> BTreeSet<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = vec![start.to_owned()];
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(row) = commits.get(&id) {
            for parent in commit_parents(row) {
                stack.push(parent);
            }
        }
    }
    seen
}

fn is_ancestor(commits: &BTreeMap<String, CommitRow>, ancestor: &str, descendant: &str) -> bool {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = vec![descendant.to_owned()];
    while let Some(id) = stack.pop() {
        if id == ancestor {
            return true;
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(row) = commits.get(&id) {
            for parent in commit_parents(row) {
                stack.push(parent);
            }
        }
    }
    false
}

fn commit_depth(
    commits: &BTreeMap<String, CommitRow>,
    id: &str,
    visiting: &mut BTreeSet<String>,
    memo: &mut BTreeMap<String, usize>,
) -> usize {
    if let Some(&depth) = memo.get(id) {
        return depth;
    }
    if !visiting.insert(id.to_owned()) {
        return 0;
    }
    let depth = match commits.get(id) {
        Some(row) => commit_parents(row)
            .into_iter()
            .map(|parent| commit_depth(commits, &parent, visiting, memo))
            .max()
            .map_or(0, |maximum| maximum + 1),
        None => 0,
    };
    visiting.remove(id);
    memo.insert(id.to_owned(), depth);
    depth
}

fn merge_base_commit(commits: &BTreeMap<String, CommitRow>, a: &str, b: &str) -> Option<String> {
    let left_anc = commit_ancestors(commits, a);
    let right_anc = commit_ancestors(commits, b);
    let mut visiting: BTreeSet<String> = BTreeSet::new();
    let mut memo: BTreeMap<String, usize> = BTreeMap::new();
    let mut best: Option<(usize, String)> = None;
    for id in left_anc.intersection(&right_anc) {
        let id = id.as_str();
        let depth = commit_depth(commits, id, &mut visiting, &mut memo);
        let replace = match &best {
            None => true,
            Some((best_depth, best_id)) => {
                depth > *best_depth || (depth == *best_depth && id < best_id.as_str())
            }
        };
        if replace {
            best = Some((depth, id.to_owned()));
        }
    }
    best.map(|(_, id)| id)
}

async fn working_tree_clean(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    head: Option<&CommitRow>,
) -> Result<bool, AppError> {
    let working = working_meta(pool, tenant, workspace_id).await?;
    let reference = match head {
        Some(commit) => revision_meta(pool, tenant, workspace_id, commit.revision).await?,
        None => revision_meta(pool, tenant, workspace_id, 0)
            .await
            .unwrap_or_default(),
    };
    Ok(meta_delta(&reference, &working).total == 0)
}

fn workspace_git_dirty(workspace_id: &str, action: &str) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "workspace_git_dirty",
        format!(
            "workspace {workspace_id} has uncommitted changes; commit or restore before {action}"
        ),
    )
}

async fn status_value(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
) -> Result<Value, AppError> {
    status(
        pool,
        tenant,
        &GitStatusRequest {
            workspace_id: workspace_id.to_owned(),
            branch: Some(branch.to_owned()),
        },
    )
    .await
}

/// `POST /api/git/merge`: merge a fetched base branch/commit into a workspace branch.
///
/// # Errors
///
/// `workspace_not_found` (404), `branch_not_found`/`commit_not_found` (404),
/// `revision_conflict`/`workspace_git_dirty`/`merge_conflict`/`operation_in_progress` (409),
/// `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow from validation through merge/conflict state.
pub async fn merge(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitMergeRequest,
) -> Result<Value, AppError> {
    validate_author(req.author.as_deref())?;
    validate_committer(req.committer.as_deref())?;
    validate_trailers(&req.trailers)?;
    if let Some(message) = req.message.as_deref() {
        validate_commit_message(message)?;
    }
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    let Some(from) = req
        .from
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(git_invalid(
            "merge requires from (a source branch name or local commit id)",
        ));
    };
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or(current_branch);
    validate_branch_name(&branch_name)?;
    ensure_no_operation(pool, tenant, &meta.id).await?;
    let branch = get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .ok_or_else(|| branch_not_found(&branch_name))?;
    let (source_commit_id, source_ref) = resolve_ref(pool, tenant, &meta.id, from).await?;
    let source_label = source_ref.unwrap_or_else(|| short_commit(&source_commit_id));
    let commits = load_commits(pool, tenant, &meta.id).await?;
    let source_commit = commits
        .get(&source_commit_id)
        .ok_or_else(|| commit_not_found(&source_commit_id))?;
    if branch.head_commit.as_deref() == Some(source_commit_id.as_str()) {
        let head = get_commit(pool, tenant, &meta.id, &source_commit_id)
            .await?
            .map(|row| commit_json(&row));
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        return Ok(json!({
            "workspace_id": meta.id,
            "branch": branch_name,
            "operation": "merge",
            "strategy": "up_to_date",
            "source": source_label,
            "commit": head,
            "parents": commit_parents(source_commit),
            "revision": meta.revision,
            "conflicts": [],
            "status": status_out,
        }));
    }
    let head_commit = match branch.head_commit.as_deref() {
        Some(commit_id) => Some(
            get_commit(pool, tenant, &meta.id, commit_id)
                .await?
                .ok_or_else(|| commit_not_found(commit_id))?,
        ),
        None => None,
    };
    if !working_tree_clean(pool, tenant, &meta.id, head_commit.as_ref()).await? {
        return Err(workspace_git_dirty(&meta.id, "merging"));
    }
    let source_tree = load_tree(
        pool,
        tenant,
        &meta.id,
        TreeSource::Revision(source_commit.revision),
    )
    .await?;
    let ours_tree = match &head_commit {
        Some(commit) => {
            load_tree(
                pool,
                tenant,
                &meta.id,
                TreeSource::Revision(commit.revision),
            )
            .await?
        }
        None => load_tree_optional(pool, tenant, &meta.id, 0).await?,
    };
    let fast_forward = match branch.head_commit.as_deref() {
        None => true,
        Some(head_id) => is_ancestor(&commits, head_id, &source_commit_id),
    };
    if fast_forward {
        let mut tx = pool.begin().await?;
        let (revision, _previous) = materialize_tree_tx(
            &mut tx,
            tenant,
            &meta.id,
            &source_tree,
            "restore",
            req.expected_revision,
        )
        .await?;
        sqlx::query(
            "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(&branch_name)
        .bind(&source_commit_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        let head = get_commit(pool, tenant, &meta.id, &source_commit_id)
            .await?
            .map(|row| commit_json(&row));
        return Ok(json!({
            "workspace_id": meta.id,
            "branch": branch_name,
            "operation": "merge",
            "strategy": "fast_forward",
            "source": source_label,
            "commit": head,
            "parents": commit_parents(source_commit),
            "revision": revision,
            "conflicts": [],
            "status": status_out,
        }));
    }
    let base_tree = match merge_base_commit(
        &commits,
        branch.head_commit.as_deref().unwrap_or_default(),
        &source_commit_id,
    ) {
        Some(base_id) => match commits.get(&base_id) {
            Some(row) => {
                load_tree(pool, tenant, &meta.id, TreeSource::Revision(row.revision)).await?
            }
            None => load_tree_optional(pool, tenant, &meta.id, 0).await?,
        },
        None => load_tree_optional(pool, tenant, &meta.id, 0).await?,
    };
    let outcome = merge::merge_trees(&base_tree, &ours_tree, &source_tree, &source_label)
        .map_err(too_many_conflicts)?;
    let author = req
        .author
        .clone()
        .or_else(|| {
            head_commit
                .as_ref()
                .and_then(|commit| commit.author.clone())
        })
        .unwrap_or_else(|| "coding-git".to_owned());
    let committer = req.committer.clone().unwrap_or_else(|| author.clone());
    let message = req
        .message
        .clone()
        .unwrap_or_else(|| format!("Merge {source_label} into {branch_name}"));
    let committed_message = compose_commit_message(&message, &req.trailers)?;
    if !outcome.conflicts.is_empty() {
        let mut tx = pool.begin().await?;
        let (conflict_revision, pre_revision) = materialize_tree_tx(
            &mut tx,
            tenant,
            &meta.id,
            &outcome.tree,
            "restore",
            req.expected_revision,
        )
        .await?;
        let state = OperationState::Merge(MergeState {
            branch: branch_name.clone(),
            source_ref: Some(source_label.clone()),
            source_commit: source_commit_id.clone(),
            pre_head_commit: branch.head_commit.clone(),
            pre_revision,
            message: committed_message,
            author: Some(author),
            committer: Some(committer),
            trailers: req.trailers.clone(),
            conflicts: outcome.conflicts.clone(),
            conflict_revision,
            truncated: outcome.truncated,
        });
        save_operation_tx(&mut tx, tenant, &meta.id, &state).await?;
        tx.commit().await?;
        let report = conflict_report_json(
            "merge",
            &branch_name,
            Some(&source_label),
            conflict_revision,
            &outcome.conflicts,
            outcome.truncated,
        );
        return Err(conflict_error("merge_conflict", report));
    }
    let mut tx = pool.begin().await?;
    let (revision, _previous) = materialize_tree_tx(
        &mut tx,
        tenant,
        &meta.id,
        &outcome.tree,
        "restore",
        req.expected_revision,
    )
    .await?;
    let parents: Vec<String> = match (&branch.head_commit, source_commit_id.clone()) {
        (Some(head), source) => vec![head.clone(), source],
        (None, source) => vec![source],
    };
    let tree_sha = crate::dev_container::git_checkout::workspace_tree_sha(&outcome.tree)?;
    let committed_at = now_epoch_tx(&mut tx).await?;
    let commit_id = crate::dev_container::git_checkout::build_commit(
        &tree_sha,
        &parents,
        &committed_message,
        Some(&author),
        Some(&committer),
        committed_at,
    )?
    .sha;
    insert_commit_tx(
        &mut tx,
        tenant,
        &meta.id,
        NewCommit {
            commit_id: &commit_id,
            branch: &branch_name,
            parent_commit: parents.first().map(String::as_str),
            parents: &parents,
            revision,
            message: &committed_message,
            author: Some(&author),
            committer: Some(&committer),
            trailers: &req.trailers,
            committed_at,
        },
    )
    .await?;
    set_commit_label_tx(
        &mut tx,
        tenant,
        &meta.id,
        revision,
        &branch_name,
        "merge",
        &commit_id,
    )
    .await?;
    sqlx::query(
        "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&branch_name)
    .bind(&commit_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
    let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
        .await?
        .map(|row| commit_json(&row));
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "operation": "merge",
        "strategy": "merge_commit",
        "source": source_label,
        "commit": commit_value,
        "parents": parents,
        "revision": revision,
        "conflicts": [],
        "status": status_out,
    }))
}

struct RebaseContext<'a> {
    pool: &'a sqlx::PgPool,
    tenant: &'a str,
    workspace_id: &'a str,
    branch: &'a str,
    onto_ref: Option<&'a str>,
    onto_commit: &'a str,
    pre_head_commit: &'a str,
    pre_revision: i64,
    current_tree: Tree,
    current_head: String,
    remaining: Vec<ReplayCommitState>,
    commits: BTreeMap<String, CommitRow>,
    replayed: usize,
    total_commits: usize,
    last_revision: i64,
}

enum ReplayOutcome {
    Completed {
        head_commit: String,
        revision: i64,
    },
    Conflict {
        state: Box<RebaseState>,
        report: Value,
    },
}

#[allow(clippy::too_many_lines)] // reason: one replay loop over the remaining original commits.
async fn replay_rebase_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ctx: &mut RebaseContext<'_>,
) -> Result<ReplayOutcome, AppError> {
    let remaining = ctx.remaining.clone();
    for (index, commit) in remaining.iter().enumerate() {
        let base_tree = match commit.parent_commit.as_deref() {
            Some(parent) => match ctx.commits.get(parent) {
                Some(row) => {
                    load_tree(
                        ctx.pool,
                        ctx.tenant,
                        ctx.workspace_id,
                        TreeSource::Revision(row.revision),
                    )
                    .await?
                }
                None => load_tree_optional(ctx.pool, ctx.tenant, ctx.workspace_id, 0).await?,
            },
            None => load_tree_optional(ctx.pool, ctx.tenant, ctx.workspace_id, 0).await?,
        };
        let theirs_tree = load_tree(
            ctx.pool,
            ctx.tenant,
            ctx.workspace_id,
            TreeSource::Revision(commit.revision),
        )
        .await?;
        let label = short_commit(&commit.commit_id);
        let outcome = merge::merge_trees(&base_tree, &ctx.current_tree, &theirs_tree, &label)
            .map_err(too_many_conflicts)?;
        if !outcome.conflicts.is_empty() {
            let (conflict_revision, _previous) = materialize_tree_tx(
                tx,
                ctx.tenant,
                ctx.workspace_id,
                &outcome.tree,
                "restore",
                None,
            )
            .await?;
            let state = RebaseState {
                branch: ctx.branch.to_owned(),
                onto_ref: ctx.onto_ref.map(str::to_owned),
                onto_commit: ctx.onto_commit.to_owned(),
                pre_head_commit: ctx.pre_head_commit.to_owned(),
                pre_revision: ctx.pre_revision,
                current_head: ctx.current_head.clone(),
                remaining: remaining[index..].to_vec(),
                conflicts: outcome.conflicts.clone(),
                conflict_revision,
                truncated: outcome.truncated,
                replayed: ctx.replayed,
                total_commits: ctx.total_commits,
            };
            let report = conflict_report_json(
                "rebase",
                ctx.branch,
                Some(&label),
                conflict_revision,
                &outcome.conflicts,
                outcome.truncated,
            );
            return Ok(ReplayOutcome::Conflict {
                state: Box::new(state),
                report,
            });
        }
        let (revision, _previous) = materialize_tree_tx(
            tx,
            ctx.tenant,
            ctx.workspace_id,
            &outcome.tree,
            "restore",
            None,
        )
        .await?;
        let committer = commit.committer.clone().or_else(|| commit.author.clone());
        let parents = vec![ctx.current_head.clone()];
        let tree_sha = crate::dev_container::git_checkout::workspace_tree_sha(&outcome.tree)?;
        let committed_at = now_epoch_tx(tx).await?;
        let commit_id = crate::dev_container::git_checkout::build_commit(
            &tree_sha,
            &parents,
            &commit.message,
            commit.author.as_deref(),
            committer.as_deref(),
            committed_at,
        )?
        .sha;
        insert_commit_tx(
            tx,
            ctx.tenant,
            ctx.workspace_id,
            NewCommit {
                commit_id: &commit_id,
                branch: ctx.branch,
                parent_commit: Some(&ctx.current_head),
                parents: &parents,
                revision,
                message: &commit.message,
                author: commit.author.as_deref(),
                committer: committer.as_deref(),
                trailers: &commit.trailers,
                committed_at,
            },
        )
        .await?;
        set_commit_label_tx(
            tx,
            ctx.tenant,
            ctx.workspace_id,
            revision,
            ctx.branch,
            "rebase",
            &commit_id,
        )
        .await?;
        ctx.current_head = commit_id;
        ctx.current_tree = outcome.tree;
        ctx.replayed += 1;
        ctx.last_revision = revision;
    }
    Ok(ReplayOutcome::Completed {
        head_commit: ctx.current_head.clone(),
        revision: ctx.last_revision,
    })
}

/// `POST /api/git/rebase`: replay a workspace branch's commits onto a fetched base.
///
/// # Errors
///
/// `workspace_not_found` (404), `branch_not_found`/`commit_not_found` (404),
/// `revision_conflict`/`workspace_git_dirty`/`rebase_conflict`/`operation_in_progress` (409),
/// `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: one tenant-scoped flow from validation through replay/conflict state.
pub async fn rebase(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitRebaseRequest,
) -> Result<Value, AppError> {
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    let Some(onto_spec) = req
        .onto
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(git_invalid(
            "rebase requires onto (a base branch name or local commit id)",
        ));
    };
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or(current_branch);
    validate_branch_name(&branch_name)?;
    ensure_no_operation(pool, tenant, &meta.id).await?;
    let branch = get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .ok_or_else(|| branch_not_found(&branch_name))?;
    let head_commit_id = branch.head_commit.clone().ok_or_else(|| {
        AppError::coded(
            StatusCode::CONFLICT,
            "branch_unborn",
            format!("branch {branch_name:?} has no local commit to rebase"),
        )
    })?;
    let (onto_commit_id, onto_ref) = resolve_ref(pool, tenant, &meta.id, onto_spec).await?;
    let head_commit = get_commit(pool, tenant, &meta.id, &head_commit_id)
        .await?
        .ok_or_else(|| commit_not_found(&head_commit_id))?;
    if branch.head_commit.as_deref() == Some(onto_commit_id.as_str()) {
        let head = get_commit(pool, tenant, &meta.id, &head_commit_id)
            .await?
            .map(|row| commit_json(&row));
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        return Ok(json!({
            "workspace_id": meta.id,
            "branch": branch_name,
            "operation": "rebase",
            "strategy": "up_to_date",
            "onto": onto_ref,
            "onto_commit": onto_commit_id,
            "commit": head,
            "commits": [],
            "rewritten": 0,
            "revision": meta.revision,
            "linear_history": true,
            "parents": commit_parents(&head_commit),
            "status": status_out,
        }));
    }
    if !working_tree_clean(pool, tenant, &meta.id, Some(&head_commit)).await? {
        return Err(workspace_git_dirty(&meta.id, "rebasing"));
    }
    let commits = load_commits(pool, tenant, &meta.id).await?;
    let onto_commit = commits
        .get(&onto_commit_id)
        .ok_or_else(|| commit_not_found(&onto_commit_id))?
        .clone();
    let onto_tree = load_tree(
        pool,
        tenant,
        &meta.id,
        TreeSource::Revision(onto_commit.revision),
    )
    .await?;
    if is_ancestor(&commits, &head_commit_id, &onto_commit_id) {
        let mut tx = pool.begin().await?;
        let (revision, _previous) = materialize_tree_tx(
            &mut tx,
            tenant,
            &meta.id,
            &onto_tree,
            "restore",
            req.expected_revision,
        )
        .await?;
        sqlx::query(
            "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(&branch_name)
        .bind(&onto_commit_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        let head = get_commit(pool, tenant, &meta.id, &onto_commit_id)
            .await?
            .map(|row| commit_json(&row));
        return Ok(json!({
            "workspace_id": meta.id,
            "branch": branch_name,
            "operation": "rebase",
            "strategy": "fast_forward",
            "onto": onto_ref,
            "onto_commit": onto_commit_id,
            "commit": head,
            "commits": [],
            "rewritten": 0,
            "revision": revision,
            "linear_history": true,
            "parents": commit_parents(&onto_commit),
            "status": status_out,
        }));
    }
    let base_id = merge_base_commit(&commits, &head_commit_id, &onto_commit_id);
    let mut replay: Vec<ReplayCommitState> = Vec::new();
    let mut cursor = Some(head_commit_id.clone());
    while let Some(id) = cursor {
        if Some(id.as_str()) == base_id.as_deref() {
            break;
        }
        let row = commits.get(&id).ok_or_else(|| commit_not_found(&id))?;
        let parents = commit_parents(row);
        let first_parent = parents
            .first()
            .cloned()
            .or_else(|| row.parent_commit.clone());
        replay.push(ReplayCommitState {
            commit_id: row.commit_id.clone(),
            revision: row.revision,
            message: row.message.clone(),
            author: row.author.clone(),
            committer: row.committer.clone(),
            trailers: commit_trailers(row),
            parent_commit: first_parent.clone(),
        });
        cursor = first_parent;
        if replay.len() > MAX_REBASE_COMMITS {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "rebase_too_many_commits",
                format!("rebase would replay more than {MAX_REBASE_COMMITS} commits"),
            ));
        }
    }
    replay.reverse();
    let total_commits = replay.len();
    let mut ctx = RebaseContext {
        pool,
        tenant,
        workspace_id: &meta.id,
        branch: &branch_name,
        onto_ref: onto_ref.as_deref(),
        onto_commit: &onto_commit_id,
        pre_head_commit: &head_commit_id,
        pre_revision: meta.revision,
        current_tree: onto_tree,
        current_head: onto_commit_id.clone(),
        remaining: replay,
        commits,
        replayed: 0,
        total_commits,
        last_revision: meta.revision,
    };
    let mut tx = pool.begin().await?;
    let outcome = replay_rebase_in_tx(&mut tx, &mut ctx).await?;
    match outcome {
        ReplayOutcome::Conflict { state, report } => {
            let state_value = OperationState::Rebase(*state);
            save_operation_tx(&mut tx, tenant, &meta.id, &state_value).await?;
            tx.commit().await?;
            Err(conflict_error("rebase_conflict", report))
        }
        ReplayOutcome::Completed {
            head_commit: new_head,
            revision,
        } => {
            sqlx::query(
                "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(&branch_name)
            .bind(&new_head)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
            let commit_value = get_commit(pool, tenant, &meta.id, &new_head)
                .await?
                .map(|row| commit_json(&row));
            let new_parents = commit_value
                .as_ref()
                .and_then(|value| value.get("parents").cloned())
                .unwrap_or_else(|| json!([]));
            Ok(json!({
                "workspace_id": meta.id,
                "branch": branch_name,
                "operation": "rebase",
                "strategy": "rebase",
                "onto": onto_ref,
                "onto_commit": onto_commit_id,
                "commit": commit_value,
                "rewritten": total_commits,
                "revision": revision,
                "linear_history": true,
                "parents": new_parents,
                "status": status_out,
            }))
        }
    }
}

fn check_resolved_conflicts(
    operation: &str,
    branch: &str,
    source: Option<&str>,
    revision: i64,
    conflicts: &[ConflictEntry],
    truncated: bool,
    working: &Tree,
) -> Result<(), AppError> {
    let mut unresolved: Vec<String> = Vec::new();
    for conflict in conflicts {
        if let Some(file) = working.get(&conflict.path) {
            let sha = sha256_hex(&file.data);
            let markers = !conflict.binary && merge::has_conflict_markers(&file.data);
            if sha == conflict.materialized_sha256 || markers {
                unresolved.push(conflict.path.clone());
            }
        }
    }
    if unresolved.is_empty() {
        return Ok(());
    }
    let mut report =
        conflict_report_json(operation, branch, source, revision, conflicts, truncated);
    if let Some(object) = report.as_object_mut() {
        object.insert("unresolved".to_owned(), json!(unresolved));
    }
    Err(conflict_error(
        if operation == "rebase" {
            "rebase_conflict"
        } else {
            "merge_conflict"
        },
        report,
    ))
}

/// `POST /api/git/continue`: finish an in-progress merge or rebase with the resolved tree.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found` (404), `revision_conflict`/`merge_conflict`/
/// `rebase_conflict`/`no_operation` (409), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: continue completes either operation kind with its own state.
pub async fn continue_operation(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitOperationRequest,
) -> Result<Value, AppError> {
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let Some(state) = load_operation(pool, tenant, &meta.id).await? else {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "no_operation",
            "no merge or rebase is in progress in this workspace",
        ));
    };
    match state {
        OperationState::Merge(merge_state) => {
            if let Some(requested) = req.branch.as_deref()
                && requested != merge_state.branch
            {
                return Err(git_invalid(format!(
                    "branch {requested:?} does not match the in-progress merge on {:?}",
                    merge_state.branch
                )));
            }
            let working = load_tree(pool, tenant, &meta.id, TreeSource::Working).await?;
            check_resolved_conflicts(
                "merge",
                &merge_state.branch,
                merge_state.source_ref.as_deref(),
                merge_state.conflict_revision,
                &merge_state.conflicts,
                merge_state.truncated,
                &working,
            )?;
            let branch = get_branch(pool, tenant, &meta.id, &merge_state.branch)
                .await?
                .ok_or_else(|| branch_not_found(&merge_state.branch))?;
            let parents: Vec<String> = match &merge_state.pre_head_commit {
                Some(head) => vec![head.clone(), merge_state.source_commit.clone()],
                None => vec![merge_state.source_commit.clone()],
            };
            let revision = meta.revision;
            let tree_sha = crate::dev_container::git_checkout::workspace_tree_sha(&working)?;
            let mut tx = pool.begin().await?;
            let committed_at = now_epoch_tx(&mut tx).await?;
            let commit_id = crate::dev_container::git_checkout::build_commit(
                &tree_sha,
                &parents,
                &merge_state.message,
                merge_state.author.as_deref(),
                merge_state.committer.as_deref(),
                committed_at,
            )?
            .sha;
            insert_commit_tx(
                &mut tx,
                tenant,
                &meta.id,
                NewCommit {
                    commit_id: &commit_id,
                    branch: &merge_state.branch,
                    parent_commit: parents.first().map(String::as_str),
                    parents: &parents,
                    revision,
                    message: &merge_state.message,
                    author: merge_state.author.as_deref(),
                    committer: merge_state.committer.as_deref(),
                    trailers: &merge_state.trailers,
                    committed_at,
                },
            )
            .await?;
            set_commit_label_tx(
                &mut tx,
                tenant,
                &meta.id,
                revision,
                &merge_state.branch,
                "merge",
                &commit_id,
            )
            .await?;
            sqlx::query(
                "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(&merge_state.branch)
            .bind(&commit_id)
            .execute(&mut *tx)
            .await?;
            clear_operation_tx(&mut tx, tenant, &meta.id).await?;
            tx.commit().await?;
            let status_out = status_value(pool, tenant, &meta.id, &merge_state.branch).await?;
            let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
                .await?
                .map(|row| commit_json(&row));
            let previous = branch.head_commit;
            Ok(json!({
                "workspace_id": meta.id,
                "branch": merge_state.branch,
                "operation": "merge",
                "strategy": "merge_commit",
                "commit": commit_value,
                "parents": parents,
                "previous_head_commit": previous,
                "revision": revision,
                "conflicts": [],
                "status": status_out,
            }))
        }
        OperationState::Rebase(rebase_state) => {
            if let Some(requested) = req.branch.as_deref()
                && requested != rebase_state.branch
            {
                return Err(git_invalid(format!(
                    "branch {requested:?} does not match the in-progress rebase on {:?}",
                    rebase_state.branch
                )));
            }
            let working = load_tree(pool, tenant, &meta.id, TreeSource::Working).await?;
            let source_label = rebase_state
                .onto_ref
                .clone()
                .unwrap_or_else(|| short_commit(&rebase_state.onto_commit));
            check_resolved_conflicts(
                "rebase",
                &rebase_state.branch,
                Some(&source_label),
                rebase_state.conflict_revision,
                &rebase_state.conflicts,
                rebase_state.truncated,
                &working,
            )?;
            if rebase_state.remaining.is_empty() {
                let mut tx = pool.begin().await?;
                sqlx::query(
                    "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
                     WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
                )
                .bind(tenant)
                .bind(&meta.id)
                .bind(&rebase_state.branch)
                .bind(&rebase_state.current_head)
                .execute(&mut *tx)
                .await?;
                clear_operation_tx(&mut tx, tenant, &meta.id).await?;
                tx.commit().await?;
                let status_out = status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                let commit_value = get_commit(pool, tenant, &meta.id, &rebase_state.current_head)
                    .await?
                    .map(|row| commit_json(&row));
                return Ok(json!({
                    "workspace_id": meta.id,
                    "branch": rebase_state.branch,
                    "operation": "rebase",
                    "strategy": "rebase",
                    "onto": rebase_state.onto_ref,
                    "onto_commit": rebase_state.onto_commit,
                    "commit": commit_value,
                    "rewritten": rebase_state.total_commits,
                    "revision": meta.revision,
                    "linear_history": true,
                    "parents": commit_value.as_ref().and_then(|value| value.get("parents").cloned()).unwrap_or_else(|| json!([])),
                    "status": status_out,
                }));
            }
            let Some((current_commit, rest)) = rebase_state.remaining.split_first() else {
                return Err(AppError::Unavailable(
                    "rebase operation state has no remaining commits".to_owned(),
                ));
            };
            let commits = load_commits(pool, tenant, &meta.id).await?;
            let revision = meta.revision;
            let committer = current_commit
                .committer
                .clone()
                .or_else(|| current_commit.author.clone());
            let parents = vec![rebase_state.current_head.clone()];
            let tree_sha = crate::dev_container::git_checkout::workspace_tree_sha(&working)?;
            let mut tx = pool.begin().await?;
            let committed_at = now_epoch_tx(&mut tx).await?;
            let commit_id = crate::dev_container::git_checkout::build_commit(
                &tree_sha,
                &parents,
                &current_commit.message,
                current_commit.author.as_deref(),
                committer.as_deref(),
                committed_at,
            )?
            .sha;
            insert_commit_tx(
                &mut tx,
                tenant,
                &meta.id,
                NewCommit {
                    commit_id: &commit_id,
                    branch: &rebase_state.branch,
                    parent_commit: Some(&rebase_state.current_head),
                    parents: &parents,
                    revision,
                    message: &current_commit.message,
                    author: current_commit.author.as_deref(),
                    committer: committer.as_deref(),
                    trailers: &current_commit.trailers,
                    committed_at,
                },
            )
            .await?;
            set_commit_label_tx(
                &mut tx,
                tenant,
                &meta.id,
                revision,
                &rebase_state.branch,
                "rebase",
                &commit_id,
            )
            .await?;
            let replayed = rebase_state.replayed + 1;
            if rest.is_empty() {
                sqlx::query(
                    "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
                     WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
                )
                .bind(tenant)
                .bind(&meta.id)
                .bind(&rebase_state.branch)
                .bind(&commit_id)
                .execute(&mut *tx)
                .await?;
                clear_operation_tx(&mut tx, tenant, &meta.id).await?;
                tx.commit().await?;
                let status_out = status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
                    .await?
                    .map(|row| commit_json(&row));
                return Ok(json!({
                    "workspace_id": meta.id,
                    "branch": rebase_state.branch,
                    "operation": "rebase",
                    "strategy": "rebase",
                    "onto": rebase_state.onto_ref,
                    "onto_commit": rebase_state.onto_commit,
                    "commit": commit_value,
                    "rewritten": rebase_state.total_commits,
                    "revision": revision,
                    "linear_history": true,
                    "parents": commit_value.as_ref().and_then(|value| value.get("parents").cloned()).unwrap_or_else(|| json!([])),
                    "status": status_out,
                }));
            }
            let mut ctx = RebaseContext {
                pool,
                tenant,
                workspace_id: &meta.id,
                branch: &rebase_state.branch,
                onto_ref: rebase_state.onto_ref.as_deref(),
                onto_commit: &rebase_state.onto_commit,
                pre_head_commit: &rebase_state.pre_head_commit,
                pre_revision: rebase_state.pre_revision,
                current_tree: working,
                current_head: commit_id.clone(),
                remaining: rest.to_vec(),
                commits,
                replayed,
                total_commits: rebase_state.total_commits,
                last_revision: revision,
            };
            let outcome = replay_rebase_in_tx(&mut tx, &mut ctx).await?;
            match outcome {
                ReplayOutcome::Conflict { state, report } => {
                    let state_value = OperationState::Rebase(*state);
                    save_operation_tx(&mut tx, tenant, &meta.id, &state_value).await?;
                    tx.commit().await?;
                    Err(conflict_error("rebase_conflict", report))
                }
                ReplayOutcome::Completed {
                    head_commit: new_head,
                    revision: final_revision,
                } => {
                    sqlx::query(
                        "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
                         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3",
                    )
                    .bind(tenant)
                    .bind(&meta.id)
                    .bind(&rebase_state.branch)
                    .bind(&new_head)
                    .execute(&mut *tx)
                    .await?;
                    clear_operation_tx(&mut tx, tenant, &meta.id).await?;
                    tx.commit().await?;
                    let status_out =
                        status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                    let commit_value = get_commit(pool, tenant, &meta.id, &new_head)
                        .await?
                        .map(|row| commit_json(&row));
                    Ok(json!({
                        "workspace_id": meta.id,
                        "branch": rebase_state.branch,
                        "operation": "rebase",
                        "strategy": "rebase",
                        "onto": rebase_state.onto_ref,
                        "onto_commit": rebase_state.onto_commit,
                        "commit": commit_value,
                        "rewritten": rebase_state.total_commits,
                        "revision": final_revision,
                        "linear_history": true,
                        "parents": commit_value.as_ref().and_then(|value| value.get("parents").cloned()).unwrap_or_else(|| json!([])),
                        "status": status_out,
                    }))
                }
            }
        }
    }
}

/// `POST /api/git/abort`: restore the pre-merge/pre-rebase tree and clear the operation state.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict`/`no_operation` (409), `git_invalid` (400) or
/// a database error.
#[allow(clippy::too_many_lines)] // reason: abort handles both operation kinds and returns status.
pub async fn abort_operation(
    pool: &sqlx::PgPool,
    tenant: &str,
    req: &GitOperationRequest,
) -> Result<Value, AppError> {
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let Some(state) = load_operation(pool, tenant, &meta.id).await? else {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "no_operation",
            "no merge or rebase is in progress in this workspace",
        ));
    };
    let (kind, branch, pre_revision) = match &state {
        OperationState::Merge(merge_state) => (
            "merge",
            merge_state.branch.clone(),
            merge_state.pre_revision,
        ),
        OperationState::Rebase(rebase_state) => (
            "rebase",
            rebase_state.branch.clone(),
            rebase_state.pre_revision,
        ),
    };
    if let Some(requested) = req.branch.as_deref()
        && requested != branch
    {
        return Err(git_invalid(format!(
            "branch {requested:?} does not match the in-progress {kind} on {branch:?}"
        )));
    }
    let tree = load_tree(pool, tenant, &meta.id, TreeSource::Revision(pre_revision)).await?;
    let mut tx = pool.begin().await?;
    let (revision, _previous) = materialize_tree_tx(
        &mut tx,
        tenant,
        &meta.id,
        &tree,
        "restore",
        req.expected_revision,
    )
    .await?;
    clear_operation_tx(&mut tx, tenant, &meta.id).await?;
    tx.commit().await?;
    let status_out = status_value(pool, tenant, &meta.id, &branch).await?;
    Ok(json!({
        "workspace_id": meta.id,
        "operation": kind,
        "aborted": true,
        "branch": branch,
        "restored_revision": pre_revision,
        "revision": revision,
        "status": status_out,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_name_validation_rejects_git_path_traversal_and_specials() {
        for good in ["main", "feature/x", "release-1.2", "feature/user_name-1"] {
            assert!(validate_branch_name(good).is_ok(), "{good} should be valid");
        }
        for bad in [
            "",
            " ",
            " main",
            "main ",
            "/main",
            "main/",
            "-main",
            "main..x",
            "a//b",
            "main.lock",
            "main.",
            "a@{b}",
            "a:b",
            "a b",
            "a~b",
            "a^b",
            "a?b",
            "a*b",
            "a\\b",
        ] {
            assert!(
                validate_branch_name(bad).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn commit_message_and_author_are_bounded() {
        assert!(validate_commit_message("fix: thing").is_ok());
        assert!(validate_commit_message("   ").is_err());
        assert!(validate_commit_message(&"x".repeat(MAX_COMMIT_MESSAGE_BYTES + 1)).is_err());
        assert!(validate_commit_message("a\0b").is_err());
        assert!(validate_author(None).is_ok());
        assert!(validate_author(Some("alice")).is_ok());
        assert!(validate_author(Some("")).is_err());
        assert!(validate_author(Some("line\nbreak")).is_err());
    }

    #[test]
    fn local_commit_id_is_deterministic_and_sensitive_to_parent_and_revision() {
        let first = local_commit_id("t", "ws", "main", None, 1, "msg", Some("a"));
        assert_eq!(first.len(), 64);
        assert_eq!(
            first,
            local_commit_id("t", "ws", "main", None, 1, "msg", Some("a"))
        );
        assert_ne!(
            first,
            local_commit_id("t", "ws", "main", None, 2, "msg", Some("a"))
        );
        assert_ne!(
            first,
            local_commit_id("t", "ws", "main", Some("parent"), 1, "msg", Some("a"))
        );
    }

    fn meta(path: &str, sha: &str, mode: i32) -> FileMetaRow {
        FileMetaRow {
            path: path.to_owned(),
            sha256: sha.to_owned(),
            mode,
        }
    }

    #[test]
    fn meta_delta_reports_added_modified_removed_and_mode_changes() {
        let reference = vec![
            meta("a.rs", "1", 420),
            meta("b.rs", "2", 420),
            meta("gone.rs", "3", 420),
        ];
        let current = vec![
            meta("a.rs", "1", 493),
            meta("b.rs", "9", 420),
            meta("new.rs", "4", 420),
        ];
        let delta = meta_delta(&reference, &current);
        assert_eq!(delta.added, vec!["new.rs"]);
        assert_eq!(delta.modified, vec!["a.rs", "b.rs"]);
        assert_eq!(delta.removed, vec!["gone.rs"]);
        assert_eq!(delta.total, 4);
        assert!(!delta.truncated);
    }

    #[test]
    fn meta_delta_truncates_lists_but_keeps_total() {
        let reference: Vec<FileMetaRow> = (0..(MAX_LISTED_PATHS + 25))
            .map(|index| meta(&format!("f{index:04}.rs"), "0", 420))
            .collect();
        let delta = meta_delta(&reference, &[]);
        assert_eq!(delta.removed.len(), MAX_LISTED_PATHS);
        assert_eq!(delta.total, MAX_LISTED_PATHS + 25);
        assert!(delta.truncated);
    }

    #[test]
    fn repo_and_ref_validation_shapes() {
        assert!(validate_repo("owner/repo").is_ok());
        assert!(validate_repo("owner").is_err());
        assert!(validate_repo("owner/..").is_err());
        assert!(validate_ref_name("main").is_ok());
        assert!(validate_ref_name("refs/heads/main").is_ok());
        assert!(validate_ref_name("").is_err());
        assert!(validate_ref_name("a b").is_err());
    }

    #[test]
    fn expected_revision_mismatch_is_a_409() {
        let meta = WorkspaceMeta {
            id: "00000000-0000-0000-0000-000000000001".to_owned(),
            name: None,
            base_kind: "empty".to_owned(),
            base_repo: None,
            base_ref: None,
            base_commit: None,
            revision: 3,
            files: 0,
            bytes: 0,
            created_at: String::new(),
            updated_at: String::new(),
            roots: Vec::new(),
        };
        assert!(check_expected(&meta, Some(3)).is_ok());
        assert!(check_expected(&meta, None).is_ok());
        let error = check_expected(&meta, Some(2)).expect_err("stale revision");
        assert!(matches!(
            error,
            AppError::Coded {
                status: StatusCode::CONFLICT,
                ..
            }
        ));
    }
}
