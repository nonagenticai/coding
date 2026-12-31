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
use crate::github_gateway::shorten_message;
use crate::workspace::{
    DiffSummary, Tree, TreeFile, WorkspaceError, diff_trees, merge_diff, sha256_hex, validate_path,
};
use crate::workspace_store::{self, WorkspaceMeta};

use super::ancestry::History;
use super::lineage::{self, Descent};
use super::merge::{self, ConflictEntry};
use super::switch;
use super::tree_rows::{self, MergeError, RowTree};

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
    /// The repository an upstream commit was fetched from; `None` for a commit made here.
    pub(crate) upstream_repo: Option<String>,
    /// The ref an upstream commit was fetched from.
    pub(crate) upstream_ref: Option<String>,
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
    floor(extract(epoch from created_at))::bigint AS created_at_epoch, \
    upstream_repo, upstream_ref";

#[cfg(test)]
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

pub(crate) fn revision_not_found(workspace_id: &str, revision: i64) -> AppError {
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

pub(crate) fn workspace_not_found(workspace_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {workspace_id}"),
    )
}

pub(crate) fn ws_error(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

pub(crate) fn commit_not_found(commit_id: &str) -> AppError {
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
pub(crate) enum OperationState {
    Merge(MergeState),
    Rebase(RebaseState),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MergeState {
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
pub(crate) struct RebaseState {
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
pub(crate) struct ReplayCommitState {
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

    fn conflict_revision(&self) -> i64 {
        match self {
            Self::Merge(state) => state.conflict_revision,
            Self::Rebase(state) => state.conflict_revision,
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
    executor: impl sqlx::PgExecutor<'_>,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<OperationState>, AppError> {
    let row: Option<(String, Value)> = sqlx::query_as(
        "SELECT kind, state FROM workspace_git_operations \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(executor)
    .await?;
    let Some((_kind, value)) = row else {
        return Ok(None);
    };
    let state: OperationState = serde_json::from_value(value).map_err(|error| {
        AppError::Unavailable(format!("stored git operation state is unreadable: {error}"))
    })?;
    Ok(Some(state))
}

fn operation_in_progress(state: &OperationState) -> AppError {
    AppError::coded(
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
    }))
}

/// Something this request read before it took its locks has changed since.
pub(crate) fn branch_moved(branch: &str) -> AppError {
    AppError::coded_retryable(
        StatusCode::CONFLICT,
        "branch_moved",
        format!(
            "branch {branch:?} or the checkout changed while this request ran; nothing was \
             changed by it. Read git status and repeat it"
        ),
    )
}

/// Lock the workspace and refuse unless it is still as the request read it: at `revision`, on
/// branch `current`, and with exactly `operation` in progress.
pub(crate) async fn lock_checkout_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
    current: &str,
    operation: Option<&OperationState>,
) -> Result<i64, AppError> {
    // Blob lock first, as everywhere: a materialise takes blobs after the workspace row.
    tree_rows::lock_blobs_tx(tx).await?;
    let locked = tree_rows::lock_workspace_tx(tx, tenant, workspace_id, revision).await?;
    let stored = load_operation(&mut **tx, tenant, workspace_id).await?;
    match (&stored, operation) {
        (None, None) => {}
        (Some(found), None) => return Err(operation_in_progress(found)),
        (found, Some(expected)) => {
            let unchanged = found
                .as_ref()
                .is_some_and(|found| json!(found) == json!(expected));
            if !unchanged {
                return Err(branch_moved(current));
            }
        }
    }
    let checked_out: Option<String> = sqlx::query_scalar(
        "SELECT current_branch FROM workspace_git_state \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await?;
    if checked_out.as_deref() != Some(current) {
        return Err(branch_moved(current));
    }
    Ok(locked)
}

/// Lock `branch` and refuse unless its head is still `seen`.
pub(crate) async fn lock_branch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
    seen: Option<&str>,
) -> Result<(), AppError> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT head_commit FROM workspace_git_branches \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(branch)
    .fetch_optional(&mut **tx)
    .await?;
    match row {
        Some((head,)) if head.as_deref() == seen => Ok(()),
        _ => Err(branch_moved(branch)),
    }
}

/// Move `branch` from the head this request saw to `commit`; a head that moved in between keeps
/// its commits.
async fn set_head_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
    seen: Option<&str>,
    commit: &str,
) -> Result<(), AppError> {
    let moved = sqlx::query(
        "UPDATE workspace_git_branches SET head_commit = $4, updated_at = now() \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3 \
           AND head_commit IS NOT DISTINCT FROM $5",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(branch)
    .bind(commit)
    .bind(seen)
    .execute(&mut **tx)
    .await?;
    if moved.rows_affected() == 1 {
        Ok(())
    } else {
        Err(branch_moved(branch))
    }
}

pub(crate) async fn ensure_no_operation(
    executor: impl sqlx::PgExecutor<'_>,
    tenant: &str,
    workspace_id: &str,
) -> Result<(), AppError> {
    if let Some(state) = load_operation(executor, tenant, workspace_id).await? {
        return Err(operation_in_progress(&state));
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
    lineage::conflicted(tx, tenant, workspace_id, state.conflict_revision()).await?;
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

/// The merge or rebase in progress ends with the files of `revision`.
async fn finish_operation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(), AppError> {
    lineage::settled(tx, tenant, workspace_id, revision).await?;
    clear_operation_tx(tx, tenant, workspace_id).await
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

fn merge_failed(error: MergeError) -> AppError {
    match error {
        MergeError::TooManyConflicts(count) => too_many_conflicts(count),
        MergeError::Load(error) => error,
    }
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

pub(crate) async fn set_commit_label_tx(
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
/// `git_invalid` (400) for an oversized name or one that git does not accept as a ref.
pub fn validate_branch_name(name: &str) -> Result<(), AppError> {
    let problem = crate::ref_name::problem(name)
        .or((name.len() > MAX_BRANCH_BYTES).then_some("it is too long"));
    if let Some(problem) = problem {
        return Err(git_invalid(format!(
            "branch name {name:?} is not a valid git branch name (1..={MAX_BRANCH_BYTES} bytes): \
             {problem}"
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
/// `git_invalid` (400) for an oversized ref or one that git does not accept.
pub fn validate_ref_name(git_ref: &str) -> Result<(), AppError> {
    let problem = crate::ref_name::problem(git_ref)
        .or((git_ref.len() > 255).then_some("it is over 255 bytes"));
    if let Some(problem) = problem {
        return Err(git_invalid(format!(
            "ref {git_ref:?} is not a valid git ref: {problem}"
        )));
    }
    Ok(())
}

pub(crate) fn clip_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    if max == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(max - 1).collect();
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

/// Ensure git state exists for a workspace inside the caller's transaction and return its
/// current branch name. A fetch creates it in the same transaction that records the fetch, so a
/// failed fetch leaves no branch row behind.
///
/// # Errors
///
/// A database error.
pub(crate) async fn ensure_state_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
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
    .execute(&mut **tx)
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
    .execute(&mut **tx)
    .await?;
    let row: (String,) = sqlx::query_as(
        "SELECT current_branch FROM workspace_git_state \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(row.0)
}

/// Ensure git state exists for a workspace and return its current branch name.
pub(crate) async fn ensure_state(
    pool: &sqlx::PgPool,
    tenant: &str,
    meta: &WorkspaceMeta,
) -> Result<String, AppError> {
    let mut tx = pool.begin().await?;
    let branch = ensure_state_tx(&mut tx, tenant, meta).await?;
    tx.commit().await?;
    Ok(branch)
}

/// The workspace's current branch name without creating state: the stored one, or the default
/// branch a first git operation would create.
///
/// # Errors
///
/// A database error.
pub(crate) async fn current_branch_or_default(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<String>, AppError> {
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT current_branch FROM workspace_git_state \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    Ok(stored)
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

/// The revision that holds the tree of `commit_id`, when the files described by `descent` took
/// that commit in. The branch pointer is no evidence of that: see [`super::lineage`].
pub(crate) async fn merged_revision(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    commit_id: &str,
    descent: &Descent,
) -> Result<Option<i64>, AppError> {
    if !descent.holds_commit(commit_id) {
        return Ok(None);
    }
    Ok(get_commit(pool, tenant, workspace_id, commit_id)
        .await?
        .map(|commit| commit.revision))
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

pub(crate) async fn list_branches(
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
        "upstream_repo": row.upstream_repo,
        "upstream_ref": row.upstream_ref,
    })
}

/// [`commit_json`] with a shortened message, for answers that are not about reading that commit.
fn commit_summary_json(row: &CommitRow) -> Value {
    let mut commit = commit_json(row);
    shorten_message(&mut commit);
    commit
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
                FROM workspace_revision_tree($1, $2::uuid, $3) f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = $1 AND b.sha256 = f.sha256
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
                    FROM workspace_revision_tree($1, $2::uuid, $3) f
                    JOIN workspace_blobs b
                      ON b.tenant_id = $1 AND b.sha256 = f.sha256
                    WHERE b.git_sha1 IS NULL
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
                FROM workspace_revision_tree($1, $2::uuid, $3) f
                LEFT JOIN workspace_blobs b
                  ON b.tenant_id = $1 AND b.sha256 = f.sha256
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
    let ordered = commit_chain(&commits, &head, MAX_CHECKOUT_COMMITS, &BTreeSet::new());
    let included: BTreeSet<String> = ordered.iter().map(|row| row.commit_id.clone()).collect();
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
        let mut parents = commit_parents(&row);
        if row.upstream_repo.is_some() {
            // The checkout does not hold the upstream history below a fetched commit.
            parents.retain(|parent| included.contains(parent));
        }
        out.push(crate::dev_container::git_checkout::CheckoutCommit {
            commit_id: row.commit_id.clone(),
            tree,
            parents,
            message: row.message.clone(),
            author: row.author.clone(),
            committer: row.committer.clone(),
            timestamp: row.created_at_epoch,
        });
    }
    Ok(out)
}

/// Commits reachable from `head` through parents, parents-first, bounded by `limit`. The walk
/// does not enter the commits in `stop`.
pub(crate) fn commit_chain(
    commits: &BTreeMap<String, CommitRow>,
    head: &str,
    limit: usize,
    stop: &BTreeSet<String>,
) -> Vec<CommitRow> {
    let mut ordered: Vec<CommitRow> = Vec::new();
    let mut visited: BTreeSet<String> = stop.clone();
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

/// Remember `commit` as the base that a delivery of this working tree compares with. Only call it
/// when the working tree contains `commit`: a base ahead of the tree would make a delivery revert
/// the upstream change. A base recorded for another ref of the repository is left alone.
pub(crate) async fn advance_base_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    git_ref: &str,
    commit: &str,
) -> Result<(), AppError> {
    let recorded = sqlx::query(
        r"
        INSERT INTO workspace_bases (tenant_id, workspace_id, repo, root, git_ref, commit, revision)
        SELECT $1, w.id, $3, '', $4, $5, w.revision FROM workspaces w
        WHERE w.tenant_id = $1 AND w.id = $2::uuid
        ON CONFLICT (workspace_id, repo, root) DO UPDATE
          SET git_ref = EXCLUDED.git_ref, commit = EXCLUDED.commit, created_at = now(),
              revision = EXCLUDED.revision
          WHERE workspace_bases.git_ref IS NULL OR workspace_bases.git_ref = EXCLUDED.git_ref
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(git_ref)
    .bind(commit)
    .execute(&mut **tx)
    .await?;
    if recorded.rows_affected() == 0 {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM workspace_base_entries \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = ''",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_base_entries (tenant_id, workspace_id, repo, root, path)
        SELECT $1, $2::uuid, $3, '', f.path
        FROM workspace_git_commits c
        JOIN LATERAL workspace_revision_tree($1, $2::uuid, c.revision) f ON true
        WHERE c.tenant_id = $1 AND c.workspace_id = $2::uuid AND c.commit_id = $4
        ON CONFLICT (workspace_id, repo, root, path) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(commit)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// [`advance_base_tx`] for a bounded delta: when the recorded base is the commit the delta was
/// computed over, the recorded deletion-candidate paths change only by the added and removed
/// paths, so they are updated in place instead of re-inserting the tree. When the recorded base
/// is another commit (a branch switch or restore moved the working tree without advancing the
/// base), patching the recorded paths would corrupt them, so the full tree is re-inserted.
///
/// # Errors
///
/// A database error.
#[allow(clippy::too_many_arguments)] // reason: one base-advance command over the recorded paths and their delta.
pub(crate) async fn advance_base_delta_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    git_ref: &str,
    base_commit: &str,
    commit: &str,
    added: &[String],
    removed: &[String],
) -> Result<(), AppError> {
    let current: Option<String> = sqlx::query_scalar(
        r"
        SELECT commit FROM workspace_bases
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = ''
          AND (git_ref IS NULL OR git_ref = $4)
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(git_ref)
    .fetch_optional(&mut **tx)
    .await?;
    if current.as_deref() != Some(base_commit) {
        tracing::info!(
            workspace_id,
            %base_commit,
            recorded = ?current,
            "the recorded base is not the delta base commit; re-inserting the base tree"
        );
        return advance_base_tx(tx, tenant, workspace_id, repo, git_ref, commit).await;
    }
    let recorded = sqlx::query(
        r"
        INSERT INTO workspace_bases (tenant_id, workspace_id, repo, root, git_ref, commit, revision)
        SELECT $1, w.id, $3, '', $4, $5, w.revision FROM workspaces w
        WHERE w.tenant_id = $1 AND w.id = $2::uuid
        ON CONFLICT (workspace_id, repo, root) DO UPDATE
          SET git_ref = EXCLUDED.git_ref, commit = EXCLUDED.commit, created_at = now(),
              revision = EXCLUDED.revision
          WHERE workspace_bases.git_ref IS NULL OR workspace_bases.git_ref = EXCLUDED.git_ref
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(git_ref)
    .bind(commit)
    .execute(&mut **tx)
    .await?;
    if recorded.rows_affected() == 0 {
        return Ok(());
    }
    if !removed.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_base_entries \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = '' \
               AND path = ANY($4)",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(repo)
        .bind(removed)
        .execute(&mut **tx)
        .await?;
    }
    if !added.is_empty() {
        sqlx::query(
            "INSERT INTO workspace_base_entries (tenant_id, workspace_id, repo, root, path) \
             SELECT $1, $2::uuid, $3, '', p FROM unnest($4::text[]) AS p \
             ON CONFLICT (workspace_id, repo, root, path) DO NOTHING",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(repo)
        .bind(added)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// [`advance_base_tx`] for a commit the branch just took in, when it came from upstream.
async fn adopt_base_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    source: Option<&CommitRow>,
) -> Result<(), AppError> {
    if let Some(row) = source
        && let (Some(repo), Some(git_ref)) = (&row.upstream_repo, &row.upstream_ref)
    {
        advance_base_tx(tx, tenant, workspace_id, repo, git_ref, &row.commit_id).await?;
    }
    Ok(())
}

/// The GitHub commit a workspace was created from; its tree is revision 0.
pub(crate) fn creation_base(meta: &WorkspaceMeta) -> Option<&str> {
    meta.base_commit
        .as_deref()
        .filter(|sha| meta.base_kind == "git" && crate::workspace_git::is_commit_sha(sha))
}

/// The commit a branch stands on: its head or, before its first commit, the commit the workspace
/// was created from.
fn branch_position(meta: &WorkspaceMeta, branch: &BranchRow) -> Option<String> {
    branch.head_commit.clone().or_else(|| {
        creation_base(meta)
            .filter(|base| branch.base_commit.as_deref() == Some(*base))
            .map(str::to_owned)
    })
}

/// The revision that holds the tree of merge base `base`.
fn merge_base_revision(
    meta: &WorkspaceMeta,
    commits: &BTreeMap<String, CommitRow>,
    base: Option<&str>,
) -> Result<i64, AppError> {
    let Some(base) = base else {
        // No shared history: compare both sides with the tree the workspace started from.
        return Ok(0);
    };
    if let Some(row) = commits.get(base) {
        return Ok(row.revision);
    }
    if creation_base(meta) == Some(base) {
        return Ok(0);
    }
    Err(AppError::coded(
        StatusCode::CONFLICT,
        "merge_base_unavailable",
        format!(
            "the workspace does not hold the tree of the common ancestor {base}; switch to the \
             branch, fetch the upstream ref again and retry"
        ),
    ))
}

/// The bounded working-tree delta between two file-meta sets.
struct MetaDelta {
    added: Vec<String>,
    modified: Vec<String>,
    removed: Vec<String>,
    total: usize,
    truncated: bool,
}

#[cfg(test)]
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

/// The bounded working-tree delta between the workspace's current files and the tree of one
/// revision, computed inside Postgres: no tree rows are transferred to the service. Lists are
/// capped at [`MAX_LISTED_PATHS`]; `total` counts every changed path.
///
/// A full-manifest revision (`base_revision IS NULL`) is read straight from
/// `workspace_revision_files`; only a sparse revision calls `workspace_revision_tree`. The two
/// cases are separate queries so a full manifest never evaluates the recursive resolver at all,
/// and an unknown revision is `revision_not_found`. The comparison is a FULL OUTER JOIN so the
/// planner hashes both sides: a LEFT JOIN with an `OR` filter over materialized CTEs degraded to
/// a nested loop over both 30k-row sides whenever the table statistics were not analysed yet.
#[allow(clippy::too_many_lines)] // reason: two explicit query texts keep the resolver off full manifests.
async fn working_delta(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    reference: i64,
) -> Result<MetaDelta, AppError> {
    let base_revision: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT base_revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(reference)
    .fetch_optional(pool)
    .await?;
    let Some(base_revision) = base_revision else {
        return Err(revision_not_found(workspace_id, reference));
    };
    type Row = (i64, i64, i64, Vec<String>, Vec<String>, Vec<String>);
    let sql = if base_revision.is_some() {
        r"
        WITH rev AS MATERIALIZED (
            SELECT t.path, t.sha256, t.mode
            FROM workspace_revision_tree($1, $2::uuid, $3) t
        ),
        working AS MATERIALIZED (
            SELECT path, sha256, mode FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ),
        diff AS MATERIALIZED (
            SELECT COALESCE(w.path, r.path) AS path,
                   CASE
                       WHEN w.path IS NULL THEN 'removed'
                       WHEN r.path IS NULL THEN 'added'
                       ELSE 'modified'
                   END AS kind
            FROM working w
            FULL OUTER JOIN rev r ON r.path = w.path
            WHERE w.path IS NULL OR r.path IS NULL
               OR w.sha256 IS DISTINCT FROM r.sha256
               OR w.mode IS DISTINCT FROM r.mode
        )
        SELECT
            (SELECT count(*) FROM diff WHERE kind = 'added'),
            (SELECT count(*) FROM diff WHERE kind = 'modified'),
            (SELECT count(*) FROM diff WHERE kind = 'removed'),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'added' ORDER BY path LIMIT $4) a), '{}'::text[]),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'modified' ORDER BY path LIMIT $4) m), '{}'::text[]),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'removed' ORDER BY path LIMIT $4) r), '{}'::text[])
        "
    } else {
        r"
        WITH rev AS MATERIALIZED (
            SELECT f.path, f.sha256, f.mode
            FROM workspace_revision_files f
            WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision = $3
        ),
        working AS MATERIALIZED (
            SELECT path, sha256, mode FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ),
        diff AS MATERIALIZED (
            SELECT COALESCE(w.path, r.path) AS path,
                   CASE
                       WHEN w.path IS NULL THEN 'removed'
                       WHEN r.path IS NULL THEN 'added'
                       ELSE 'modified'
                   END AS kind
            FROM working w
            FULL OUTER JOIN rev r ON r.path = w.path
            WHERE w.path IS NULL OR r.path IS NULL
               OR w.sha256 IS DISTINCT FROM r.sha256
               OR w.mode IS DISTINCT FROM r.mode
        )
        SELECT
            (SELECT count(*) FROM diff WHERE kind = 'added'),
            (SELECT count(*) FROM diff WHERE kind = 'modified'),
            (SELECT count(*) FROM diff WHERE kind = 'removed'),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'added' ORDER BY path LIMIT $4) a), '{}'::text[]),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'modified' ORDER BY path LIMIT $4) m), '{}'::text[]),
            COALESCE((SELECT array_agg(path ORDER BY path) FROM
                (SELECT path FROM diff WHERE kind = 'removed' ORDER BY path LIMIT $4) r), '{}'::text[])
        "
    };
    let (added, modified, removed, added_paths, modified_paths, removed_paths): Row =
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(workspace_id)
            .bind(reference)
            .bind(i64::try_from(MAX_LISTED_PATHS).unwrap_or(i64::MAX))
            .fetch_one(pool)
            .await?;
    let total = usize::try_from(added + modified + removed).unwrap_or(usize::MAX);
    let truncated = added_paths.len() + modified_paths.len() + removed_paths.len() < total;
    Ok(MetaDelta {
        added: added_paths,
        modified: modified_paths,
        removed: removed_paths,
        total,
        truncated,
    })
}

/// Whether the workspace's current working tree differs from the tree at `revision`.
pub(crate) async fn working_differs_from_revision(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<bool, AppError> {
    Ok(working_delta(pool, tenant, workspace_id, revision)
        .await?
        .total
        > 0)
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
) -> Result<bool, AppError> {
    let reference = match &branch.head_commit {
        Some(commit_id) => {
            let Some(commit) = get_commit(pool, tenant, workspace_id, commit_id).await? else {
                return Ok(true);
            };
            commit.revision
        }
        None => 0,
    };
    Ok(working_delta(pool, tenant, workspace_id, reference)
        .await?
        .total
        > 0)
}

/// `POST /api/git/status`: branch, head, working-tree dirtiness, remote base and push state.
///
/// `dirty` and `working_tree` compare the files with the checked-out branch, also when another
/// branch is asked for.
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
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
    // The files belong to the checked-out branch, whichever branch was asked for.
    let is_current = branch_name == current_branch;
    let checked_out = if is_current {
        head.clone()
    } else {
        let current = get_branch(pool, tenant, &meta.id, &current_branch)
            .await?
            .ok_or_else(|| branch_not_found(&current_branch))?;
        branch_head(pool, tenant, &meta.id, &current).await?
    };
    let reference = checked_out.as_ref().map_or(0, |commit| commit.revision);
    let delta = working_delta(pool, tenant, &meta.id, reference).await?;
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
    let branch_info = branch_json(&branch, head.as_ref(), dirty && is_current);
    let pushed = branch_info
        .get("pushed")
        .cloned()
        .unwrap_or(Value::Bool(false));
    let operation = operation_status(pool, tenant, &meta.id).await?;
    let import_check = super::import_check::status(pool, tenant, &meta.id).await?;
    Ok(json!({
        "workspace_id": meta.id,
        "revision": meta.revision,
        "import_check": import_check,
        "current_branch": current_branch,
        "branch": branch_info,
        "branches": branches,
        "head": head.as_ref().map(commit_json),
        "base": base,
        "dirty": dirty,
        "working_tree": working_tree,
        "pushed": pushed,
        "operation": operation,
        "commits": commits.iter().map(commit_summary_json).collect::<Vec<_>>(),
    }))
}

/// Bytes of file content one batch of a diff loads.
const DIFF_BATCH_BYTES: i64 = 16 * 1024 * 1024;

/// Diff two stored trees. Files are compared by content hash, so only changed files are loaded,
/// in batches of about [`DIFF_BATCH_BYTES`].
async fn diff_rows(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    (from, to): (TreeSource, TreeSource),
    filter: Option<&BTreeSet<String>>,
) -> Result<DiffSummary, AppError> {
    let base = tree_rows::load_rows(&mut *conn, tenant, workspace_id, from).await?;
    let head = tree_rows::load_rows(&mut *conn, tenant, workspace_id, to).await?;
    let mut summary = diff_trees(&BTreeMap::new(), &BTreeMap::new(), None);
    let mut batch: BTreeSet<String> = BTreeSet::new();
    let mut batch_bytes = 0i64;
    let paths: BTreeSet<&String> = base.keys().chain(head.keys()).collect();
    for path in paths {
        let (old, new) = (base.get(path), head.get(path));
        if filter.is_some_and(|filter| !filter.contains(path))
            || old.map(|file| &file.sha256) == new.map(|file| &file.sha256)
        {
            continue;
        }
        batch.insert(path.clone());
        batch_bytes += old.map_or(0, |file| file.size) + new.map_or(0, |file| file.size);
        if batch_bytes >= DIFF_BATCH_BYTES {
            let piece = diff_batch(&mut *conn, tenant, workspace_id, (&base, &head), &batch);
            merge_diff(&mut summary, piece.await?);
            batch.clear();
            batch_bytes = 0;
        }
    }
    let piece = diff_batch(&mut *conn, tenant, workspace_id, (&base, &head), &batch);
    merge_diff(&mut summary, piece.await?);
    Ok(summary)
}

async fn diff_batch(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    (base, head): (&RowTree, &RowTree),
    paths: &BTreeSet<String>,
) -> Result<DiffSummary, AppError> {
    let bytes = |tree: Tree| -> BTreeMap<String, Vec<u8>> {
        tree.into_iter()
            .map(|(path, file)| (path, file.data))
            .collect()
    };
    let old = tree_rows::load_files(&mut *conn, tenant, workspace_id, base, paths).await?;
    let new = tree_rows::load_files(&mut *conn, tenant, workspace_id, head, paths).await?;
    Ok(diff_trees(&bytes(old), &bytes(new), None))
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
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
    let (from, to) = match mode {
        "working" => (
            head.as_ref().map_or(0, |commit| commit.revision),
            TreeSource::Working,
        ),
        "base" => (0, TreeSource::Working),
        "revisions" => {
            let from = req.from_revision.unwrap_or(0);
            let to = req.to_revision.unwrap_or(meta.revision);
            if from < 0 || to < 0 {
                return Err(git_invalid("revision numbers must be >= 0"));
            }
            (from, TreeSource::Revision(to))
        }
        other => {
            return Err(git_invalid(format!(
                "mode {other:?} must be working, base or revisions"
            )));
        }
    };
    let to_revision = match to {
        TreeSource::Working => meta.revision,
        TreeSource::Revision(revision) => revision,
    };
    let mut conn = pool.acquire().await?;
    let summary = diff_rows(
        &mut conn,
        tenant,
        &meta.id,
        (TreeSource::Revision(from), to),
        filter.as_ref(),
    )
    .await?;
    drop(conn);
    let summary = serde_json::to_value(&summary)
        .map_err(|_| AppError::Unavailable("diff summary could not be serialised".to_owned()))?;
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "mode": mode,
        "from_revision": from,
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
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
    if let Some(state) = load_operation(&mut *tx, tenant, &meta.id).await? {
        return Err(operation_in_progress(&state));
    }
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
    let descent = Descent::load(pool, tenant, &meta.id, revision).await?;
    descent.ensure_resolved()?;
    if let Some(head) = branch.head_commit.as_deref() {
        let undone = descent.missing_upstream(head);
        if !undone.is_empty() {
            return Err(commit_undoes_upstream(&branch_name, revision, &undone));
        }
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
    set_head_tx(
        &mut tx,
        tenant,
        &meta.id,
        &branch_name,
        branch.head_commit.as_deref(),
        &commit_id,
    )
    .await?;
    tx.commit().await?;

    let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
    let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
        .await?
        .map(|row| commit_summary_json(&row));
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "commit": commit_value,
        "revision": revision,
        "status": status_out,
        "pushed": false,
    }))
}

/// The files never took these upstream commits in, or a restore removed them again: a commit of
/// the files on top of the branch would undo them.
fn commit_undoes_upstream(branch: &str, revision: i64, commits: &[String]) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "commit_undoes_upstream",
        format!(
            "branch {branch:?} contains upstream commit(s) {} that the files of revision \
             {revision} do not have, so this commit would undo them",
            commits.join(", ")
        ),
    )
    .with_details(json!({
        "branch": branch,
        "revision": revision,
        "commits": commits,
        "hint": "Nothing was committed. Switch to the branch (POST /api/git/branch) or restore \
                 its head revision and make the change there. To undo upstream work on purpose, \
                 edit the single files.",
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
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
    let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
    let outcome_value = serde_json::to_value(&outcome)
        .map_err(|_| AppError::Unavailable("restore result could not be serialised".to_owned()))?;
    Ok(json!({
        "workspace_id": meta.id,
        "branch": branch_name,
        "target_revision": req.revision,
        "result": outcome_value,
        "status": status_out,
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    match req.operation.as_str() {
        "list" => {
            let rows = list_branches(pool, tenant, &meta.id).await?;
            let mut branches = Vec::with_capacity(rows.len());
            for row in &rows {
                let head = branch_head(pool, tenant, &meta.id, row).await?;
                let dirty = row.name == current_branch
                    && dirty_for_branch(pool, tenant, &meta.id, row).await?;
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
                "branch": branch_json(&created, head.as_ref(), false),
            }))
        }
        "switch" => {
            check_expected(&meta, req.expected_revision)?;
            let Some(name) = req.name.as_deref() else {
                return Err(git_invalid("branch switch requires name"));
            };
            validate_branch_name(name)?;
            let branch = get_branch(pool, tenant, &meta.id, name)
                .await?
                .ok_or_else(|| branch_not_found(name))?;
            let revision =
                switch::switch_branch(pool, tenant, &meta, &current_branch, &branch).await?;
            let head = branch_head(pool, tenant, &meta.id, &branch).await?;
            let dirty = dirty_for_branch(pool, tenant, &meta.id, &branch).await?;
            Ok(json!({
                "workspace_id": meta.id,
                "operation": "switch",
                "current_branch": name,
                "revision": revision,
                "files_changed": revision != meta.revision,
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

async fn working_tree_clean(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    head: Option<&CommitRow>,
) -> Result<bool, AppError> {
    let reference = head.map_or(0, |commit| commit.revision);
    Ok(working_delta(pool, tenant, workspace_id, reference)
        .await?
        .total
        == 0)
}

pub(crate) fn workspace_git_dirty(workspace_id: &str, action: &str) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "workspace_git_dirty",
        format!(
            "workspace {workspace_id} has uncommitted changes; commit or restore before {action}"
        ),
    )
}

/// The status part of another answer: [`status`] with the head's message shortened too.
pub(super) async fn status_value(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
) -> Result<Value, AppError> {
    let mut value = status(
        pool,
        tenant,
        &GitStatusRequest {
            workspace_id: workspace_id.to_owned(),
            branch: Some(branch.to_owned()),
        },
    )
    .await?;
    shorten_message(&mut value["head"]);
    Ok(value)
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or_else(|| current_branch.clone());
    validate_branch_name(&branch_name)?;
    ensure_checked_out(&branch_name, &current_branch)?;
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
    let history = History::load(pool, tenant, &meta.id, &commits).await?;
    let position = branch_position(&meta, &branch);
    // A branch without a commit of its own still has to take over the commit it stands on.
    let adopts_position =
        branch.head_commit.is_none() && position.as_deref() == Some(source_commit_id.as_str());
    if !adopts_position
        && position
            .as_deref()
            .is_some_and(|head| history.is_ancestor(&source_commit_id, head))
    {
        let head = match branch.head_commit.as_deref() {
            Some(commit_id) => get_commit(pool, tenant, &meta.id, commit_id).await?,
            None => None,
        };
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        return Ok(json!({
            "workspace_id": meta.id,
            "branch": branch_name,
            "operation": "merge",
            "strategy": "up_to_date",
            "source": source_label,
            "commit": head.as_ref().map(commit_json),
            "parents": head.as_ref().map_or_default(commit_parents),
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
    let ours_revision = head_commit.as_ref().map_or(0, |commit| commit.revision);
    let mut conn = pool.acquire().await?;
    let source_tree = tree_rows::load_rows(
        &mut conn,
        tenant,
        &meta.id,
        TreeSource::Revision(source_commit.revision),
    )
    .await?;
    let fast_forward = position
        .as_deref()
        .is_none_or(|head| history.is_ancestor(head, &source_commit_id));
    if fast_forward {
        drop(conn);
        let mut tx = pool.begin().await?;
        lock_checkout_tx(
            &mut tx,
            tenant,
            &meta.id,
            Some(meta.revision),
            &branch_name,
            None,
        )
        .await?;
        lock_branch_tx(
            &mut tx,
            tenant,
            &meta.id,
            &branch_name,
            branch.head_commit.as_deref(),
        )
        .await?;
        let (revision, _previous) = tree_rows::materialize_tx(
            &mut tx,
            tenant,
            &meta.id,
            &source_tree,
            "restore",
            req.expected_revision,
        )
        .await?;
        set_head_tx(
            &mut tx,
            tenant,
            &meta.id,
            &branch_name,
            branch.head_commit.as_deref(),
            &source_commit_id,
        )
        .await?;
        lineage::took_in(&mut tx, tenant, &meta.id, revision, &source_commit_id).await?;
        adopt_base_tx(&mut tx, tenant, &meta.id, Some(source_commit)).await?;
        tx.commit().await?;
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        let head = get_commit(pool, tenant, &meta.id, &source_commit_id)
            .await?
            .map(|row| commit_summary_json(&row));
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
    let merge_base = history.merge_base(position.as_deref().unwrap_or_default(), &source_commit_id);
    let base_revision = merge_base_revision(&meta, &commits, merge_base.as_deref())?;
    let base_tree = tree_rows::load_revision(&mut conn, tenant, &meta.id, base_revision).await?;
    let ours_tree = tree_rows::load_revision(&mut conn, tenant, &meta.id, ours_revision).await?;
    let outcome = tree_rows::merge_rows(
        &mut conn,
        tenant,
        &meta.id,
        &base_tree,
        &ours_tree,
        &source_tree,
        &source_label,
    )
    .await
    .map_err(merge_failed)?;
    drop(conn);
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
        lock_checkout_tx(
            &mut tx,
            tenant,
            &meta.id,
            Some(meta.revision),
            &branch_name,
            None,
        )
        .await?;
        lock_branch_tx(
            &mut tx,
            tenant,
            &meta.id,
            &branch_name,
            branch.head_commit.as_deref(),
        )
        .await?;
        tree_rows::put_blobs_tx(&mut tx, tenant, &outcome.blobs).await?;
        let (conflict_revision, pre_revision) = tree_rows::materialize_tx(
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
            pre_head_commit: position.clone(),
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
    lock_checkout_tx(
        &mut tx,
        tenant,
        &meta.id,
        Some(meta.revision),
        &branch_name,
        None,
    )
    .await?;
    lock_branch_tx(
        &mut tx,
        tenant,
        &meta.id,
        &branch_name,
        branch.head_commit.as_deref(),
    )
    .await?;
    tree_rows::put_blobs_tx(&mut tx, tenant, &outcome.blobs).await?;
    let (revision, _previous) = tree_rows::materialize_tx(
        &mut tx,
        tenant,
        &meta.id,
        &outcome.tree,
        "restore",
        req.expected_revision,
    )
    .await?;
    let parents: Vec<String> = position
        .into_iter()
        .chain([source_commit_id.clone()])
        .collect();
    let tree_sha = tree_rows::tree_sha(&mut tx, tenant, &meta.id, &outcome.tree).await?;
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
    set_head_tx(
        &mut tx,
        tenant,
        &meta.id,
        &branch_name,
        branch.head_commit.as_deref(),
        &commit_id,
    )
    .await?;
    adopt_base_tx(&mut tx, tenant, &meta.id, Some(source_commit)).await?;
    tx.commit().await?;
    let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
    let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
        .await?
        .map(|row| commit_summary_json(&row));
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

/// A merge or rebase writes its result into the working files, so it can only work on the branch
/// they belong to.
fn ensure_checked_out(branch: &str, current: &str) -> Result<(), AppError> {
    if branch == current {
        return Ok(());
    }
    Err(AppError::coded(
        StatusCode::CONFLICT,
        "branch_not_checked_out",
        format!(
            "branch {branch:?} is not checked out: the workspace holds the files of {current:?}, \
             and the result would be written into them. Nothing was changed"
        ),
    )
    .with_details(json!({
        "branch": branch,
        "current_branch": current,
        "hint": "Check the branch out with POST /api/git/branch (operation switch), then repeat \
                 the request.",
    })))
}

struct RebaseContext<'a> {
    tenant: &'a str,
    workspace_id: &'a str,
    branch: &'a str,
    onto_ref: Option<&'a str>,
    onto_commit: &'a str,
    pre_head_commit: &'a str,
    pre_revision: i64,
    current_tree: RowTree,
    current_head: String,
    remaining: Vec<ReplayCommitState>,
    commits: BTreeMap<String, CommitRow>,
    meta: &'a WorkspaceMeta,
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
    tree_rows::lock_blobs_tx(tx).await?;
    let remaining = ctx.remaining.clone();
    for (index, commit) in remaining.iter().enumerate() {
        let base_revision =
            merge_base_revision(ctx.meta, &ctx.commits, commit.parent_commit.as_deref())?;
        let base_tree =
            tree_rows::load_revision(tx, ctx.tenant, ctx.workspace_id, base_revision).await?;
        let theirs_tree =
            tree_rows::load_revision(tx, ctx.tenant, ctx.workspace_id, commit.revision).await?;
        let label = short_commit(&commit.commit_id);
        let outcome = tree_rows::merge_rows(
            tx,
            ctx.tenant,
            ctx.workspace_id,
            &base_tree,
            &ctx.current_tree,
            &theirs_tree,
            &label,
        )
        .await
        .map_err(merge_failed)?;
        tree_rows::put_blobs_tx(tx, ctx.tenant, &outcome.blobs).await?;
        if !outcome.conflicts.is_empty() {
            let (conflict_revision, _previous) = tree_rows::materialize_tx(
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
        let (revision, _previous) = tree_rows::materialize_tx(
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
        let tree_sha = tree_rows::tree_sha(tx, ctx.tenant, ctx.workspace_id, &outcome.tree).await?;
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    let branch_name = req.branch.clone().unwrap_or_else(|| current_branch.clone());
    validate_branch_name(&branch_name)?;
    ensure_checked_out(&branch_name, &current_branch)?;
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
    if head_commit_id == onto_commit_id {
        let head = get_commit(pool, tenant, &meta.id, &head_commit_id)
            .await?
            .map(|row| commit_summary_json(&row));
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
    let history = History::load(pool, tenant, &meta.id, &commits).await?;
    let onto_tree = {
        let mut conn = pool.acquire().await?;
        tree_rows::load_revision(&mut conn, tenant, &meta.id, onto_commit.revision).await?
    };
    if history.is_ancestor(&head_commit_id, &onto_commit_id) {
        let mut tx = pool.begin().await?;
        lock_checkout_tx(
            &mut tx,
            tenant,
            &meta.id,
            Some(meta.revision),
            &branch_name,
            None,
        )
        .await?;
        lock_branch_tx(
            &mut tx,
            tenant,
            &meta.id,
            &branch_name,
            Some(&head_commit_id),
        )
        .await?;
        let (revision, _previous) = tree_rows::materialize_tx(
            &mut tx,
            tenant,
            &meta.id,
            &onto_tree,
            "restore",
            req.expected_revision,
        )
        .await?;
        set_head_tx(
            &mut tx,
            tenant,
            &meta.id,
            &branch_name,
            Some(&head_commit_id),
            &onto_commit_id,
        )
        .await?;
        lineage::took_in(&mut tx, tenant, &meta.id, revision, &onto_commit_id).await?;
        adopt_base_tx(&mut tx, tenant, &meta.id, Some(&onto_commit)).await?;
        tx.commit().await?;
        let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
        let head = get_commit(pool, tenant, &meta.id, &onto_commit_id)
            .await?
            .map(|row| commit_summary_json(&row));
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
    let below_onto = history.ancestors(&onto_commit_id);
    let mut replay: Vec<ReplayCommitState> = Vec::new();
    let mut cursor = Some(head_commit_id.clone());
    while let Some(id) = cursor {
        if below_onto.contains(&id) {
            break;
        }
        let Some(row) = commits.get(&id).filter(|row| row.upstream_repo.is_none()) else {
            // Replaying a commit that belongs to someone else would duplicate it.
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "rebase_upstream_commit",
                format!(
                    "branch {branch_name:?} contains upstream commit {id}, which is not part of \
                     {onto_spec:?}; merge instead of rebasing"
                ),
            ));
        };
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
        meta: &meta,
        replayed: 0,
        total_commits,
        last_revision: meta.revision,
    };
    let mut tx = pool.begin().await?;
    lock_checkout_tx(
        &mut tx,
        tenant,
        &meta.id,
        Some(meta.revision),
        &branch_name,
        None,
    )
    .await?;
    lock_branch_tx(
        &mut tx,
        tenant,
        &meta.id,
        &branch_name,
        Some(&head_commit_id),
    )
    .await?;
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
            set_head_tx(
                &mut tx,
                tenant,
                &meta.id,
                &branch_name,
                Some(&head_commit_id),
                &new_head,
            )
            .await?;
            lineage::took_in(&mut tx, tenant, &meta.id, revision, &onto_commit_id).await?;
            adopt_base_tx(&mut tx, tenant, &meta.id, Some(&onto_commit)).await?;
            tx.commit().await?;
            let status_out = status_value(pool, tenant, &meta.id, &branch_name).await?;
            let commit_value = get_commit(pool, tenant, &meta.id, &new_head)
                .await?
                .map(|row| commit_summary_json(&row));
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

/// The working tree, and the content of the files that were in conflict.
async fn load_resolution(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    conflicts: &[ConflictEntry],
) -> Result<(RowTree, Tree), AppError> {
    let mut conn = pool.acquire().await?;
    let working =
        tree_rows::load_rows(&mut conn, tenant, workspace_id, TreeSource::Working).await?;
    let paths: BTreeSet<String> = conflicts.iter().map(|entry| entry.path.clone()).collect();
    let files = tree_rows::load_files(&mut conn, tenant, workspace_id, &working, &paths).await?;
    Ok((working, files))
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let Some(state) = load_operation(pool, tenant, &meta.id).await? else {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "no_operation",
            "no merge or rebase is in progress in this workspace",
        ));
    };
    // Files that do not continue the conflicted ones never had the other side in them.
    let conflict_revision = state.conflict_revision();
    let descent = Descent::load(pool, tenant, &meta.id, meta.revision).await?;
    if !descent.holds_revision(conflict_revision) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "conflict_files_replaced",
            format!(
                "the files no longer continue revision {conflict_revision}, where the {} on \
                 branch {:?} stopped, so finishing it would undo the other side's changes; call \
                 /api/git/abort and start it again",
                state.kind(),
                state.branch()
            ),
        )
        .with_details(json!({"conflict_revision": conflict_revision})));
    }
    let stored = state.clone();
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
            let (working, resolved) =
                load_resolution(pool, tenant, &meta.id, &merge_state.conflicts).await?;
            check_resolved_conflicts(
                "merge",
                &merge_state.branch,
                merge_state.source_ref.as_deref(),
                merge_state.conflict_revision,
                &merge_state.conflicts,
                merge_state.truncated,
                &resolved,
            )?;
            let branch = get_branch(pool, tenant, &meta.id, &merge_state.branch)
                .await?
                .ok_or_else(|| branch_not_found(&merge_state.branch))?;
            if branch_position(&meta, &branch) != merge_state.pre_head_commit {
                return Err(branch_moved(&merge_state.branch));
            }
            let parents: Vec<String> = match &merge_state.pre_head_commit {
                Some(head) => vec![head.clone(), merge_state.source_commit.clone()],
                None => vec![merge_state.source_commit.clone()],
            };
            let revision = meta.revision;
            let source = get_commit(pool, tenant, &meta.id, &merge_state.source_commit).await?;
            let mut tx = pool.begin().await?;
            lock_checkout_tx(
                &mut tx,
                tenant,
                &meta.id,
                Some(meta.revision),
                &merge_state.branch,
                Some(&stored),
            )
            .await?;
            lock_branch_tx(
                &mut tx,
                tenant,
                &meta.id,
                &merge_state.branch,
                branch.head_commit.as_deref(),
            )
            .await?;
            let tree_sha = tree_rows::tree_sha(&mut tx, tenant, &meta.id, &working).await?;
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
            set_head_tx(
                &mut tx,
                tenant,
                &meta.id,
                &merge_state.branch,
                branch.head_commit.as_deref(),
                &commit_id,
            )
            .await?;
            finish_operation_tx(&mut tx, tenant, &meta.id, revision).await?;
            adopt_base_tx(&mut tx, tenant, &meta.id, source.as_ref()).await?;
            tx.commit().await?;
            let status_out = status_value(pool, tenant, &meta.id, &merge_state.branch).await?;
            let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
                .await?
                .map(|row| commit_summary_json(&row));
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
            let (working, resolved) =
                load_resolution(pool, tenant, &meta.id, &rebase_state.conflicts).await?;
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
                &resolved,
            )?;
            if rebase_state.remaining.is_empty() {
                let mut tx = pool.begin().await?;
                lock_checkout_tx(
                    &mut tx,
                    tenant,
                    &meta.id,
                    Some(meta.revision),
                    &rebase_state.branch,
                    Some(&stored),
                )
                .await?;
                lock_branch_tx(
                    &mut tx,
                    tenant,
                    &meta.id,
                    &rebase_state.branch,
                    Some(&rebase_state.pre_head_commit),
                )
                .await?;
                set_head_tx(
                    &mut tx,
                    tenant,
                    &meta.id,
                    &rebase_state.branch,
                    Some(&rebase_state.pre_head_commit),
                    &rebase_state.current_head,
                )
                .await?;
                finish_operation_tx(&mut tx, tenant, &meta.id, meta.revision).await?;
                let onto = &rebase_state.onto_commit;
                lineage::took_in(&mut tx, tenant, &meta.id, meta.revision, onto).await?;
                tx.commit().await?;
                let status_out = status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                let commit_value = get_commit(pool, tenant, &meta.id, &rebase_state.current_head)
                    .await?
                    .map(|row| commit_summary_json(&row));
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
            let onto = commits.get(&rebase_state.onto_commit).cloned();
            let revision = meta.revision;
            let committer = current_commit
                .committer
                .clone()
                .or_else(|| current_commit.author.clone());
            let parents = vec![rebase_state.current_head.clone()];
            let mut tx = pool.begin().await?;
            lock_checkout_tx(
                &mut tx,
                tenant,
                &meta.id,
                Some(meta.revision),
                &rebase_state.branch,
                Some(&stored),
            )
            .await?;
            lock_branch_tx(
                &mut tx,
                tenant,
                &meta.id,
                &rebase_state.branch,
                Some(&rebase_state.pre_head_commit),
            )
            .await?;
            let tree_sha = tree_rows::tree_sha(&mut tx, tenant, &meta.id, &working).await?;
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
                set_head_tx(
                    &mut tx,
                    tenant,
                    &meta.id,
                    &rebase_state.branch,
                    Some(&rebase_state.pre_head_commit),
                    &commit_id,
                )
                .await?;
                finish_operation_tx(&mut tx, tenant, &meta.id, revision).await?;
                let onto_id = &rebase_state.onto_commit;
                lineage::took_in(&mut tx, tenant, &meta.id, revision, onto_id).await?;
                adopt_base_tx(&mut tx, tenant, &meta.id, onto.as_ref()).await?;
                tx.commit().await?;
                let status_out = status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                let commit_value = get_commit(pool, tenant, &meta.id, &commit_id)
                    .await?
                    .map(|row| commit_summary_json(&row));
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
                meta: &meta,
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
                    set_head_tx(
                        &mut tx,
                        tenant,
                        &meta.id,
                        &rebase_state.branch,
                        Some(&rebase_state.pre_head_commit),
                        &new_head,
                    )
                    .await?;
                    finish_operation_tx(&mut tx, tenant, &meta.id, final_revision).await?;
                    let onto_id = &rebase_state.onto_commit;
                    lineage::took_in(&mut tx, tenant, &meta.id, final_revision, onto_id).await?;
                    adopt_base_tx(&mut tx, tenant, &meta.id, onto.as_ref()).await?;
                    tx.commit().await?;
                    let status_out =
                        status_value(pool, tenant, &meta.id, &rebase_state.branch).await?;
                    let commit_value = get_commit(pool, tenant, &meta.id, &new_head)
                        .await?
                        .map(|row| commit_summary_json(&row));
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
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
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
    let mut tx = pool.begin().await?;
    lock_checkout_tx(
        &mut tx,
        tenant,
        &meta.id,
        Some(meta.revision),
        &branch,
        Some(&state),
    )
    .await?;
    let tree = tree_rows::load_revision(&mut tx, tenant, &meta.id, pre_revision).await?;
    let (revision, _previous) = tree_rows::materialize_tx(
        &mut tx,
        tenant,
        &meta.id,
        &tree,
        "restore",
        req.expected_revision,
    )
    .await?;
    // What the aborted operation brought into the files is gone again.
    lineage::jump(
        &mut tx,
        tenant,
        &meta.id,
        revision,
        Some(pre_revision),
        None,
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
            "./main",
            "a/.b",
            "a.lock/b",
        ] {
            assert!(
                validate_branch_name(bad).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn clip_chars_keeps_the_result_within_max_characters() {
        assert_eq!(clip_chars("short", 10), "short");
        assert_eq!(clip_chars("abcdefghij", 10), "abcdefghij");
        let clipped = clip_chars(&"x".repeat(20), 10);
        assert_eq!(clipped.chars().count(), 10);
        assert_eq!(clipped, format!("{}…", "x".repeat(9)));
        assert_eq!(clip_chars("abcdef", 0), "");
        assert_eq!(clip_chars("éééééé", 4).chars().count(), 4);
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
        assert!(validate_ref_name("./main").is_err());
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
            state: "ready".to_owned(),
            error_code: None,
            error_message: None,
            ingest: None,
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
