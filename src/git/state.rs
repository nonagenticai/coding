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

use crate::error::AppError;
use crate::workspace::{DiffSummary, Tree, TreeFile, diff_trees, sha256_hex, validate_path};
use crate::workspace_store::{self, WorkspaceMeta};

/// Default branch created for a workspace that has no git state yet.
pub const DEFAULT_BRANCH: &str = "main";
/// Largest branch name accepted.
pub const MAX_BRANCH_BYTES: usize = 255;
/// Largest commit message accepted.
pub const MAX_COMMIT_MESSAGE_BYTES: usize = 10_000;
/// Largest author string accepted.
pub const MAX_AUTHOR_BYTES: usize = 200;
/// Largest commit history returned in one status response.
const MAX_STATUS_COMMITS: usize = 50;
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
    pub(crate) revision: i64,
    pub(crate) message: String,
    pub(crate) author: Option<String>,
    pub(crate) pushed_commit: Option<String>,
    pub(crate) created_at: String,
}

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

/// Validate an optional author label.
///
/// # Errors
///
/// `git_invalid` (400) for a blank, oversized or control-character author.
pub fn validate_author(author: Option<&str>) -> Result<(), AppError> {
    let Some(author) = author else {
        return Ok(());
    };
    let trimmed = author.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AUTHOR_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(git_invalid(format!(
            "author must be 1..={MAX_AUTHOR_BYTES} non-control characters"
        )));
    }
    Ok(())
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
    let row: Option<CommitRow> = sqlx::query_as(
        r#"
        SELECT commit_id, branch, parent_commit, revision, message, author, pushed_commit,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM workspace_git_commits
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3
        "#,
    )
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

async fn list_commits(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch: &str,
) -> Result<Vec<CommitRow>, AppError> {
    let rows: Vec<CommitRow> = sqlx::query_as(
        r#"
        SELECT commit_id, branch, parent_commit, revision, message, author, pushed_commit,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM workspace_git_commits
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND branch = $3
        ORDER BY created_at DESC, commit_id DESC LIMIT $4
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(branch)
    .bind(i64::try_from(MAX_STATUS_COMMITS).unwrap_or(i64::MAX))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub(crate) fn commit_json(row: &CommitRow) -> Value {
    json!({
        "commit_id": row.commit_id,
        "branch": row.branch,
        "parent_commit": row.parent_commit,
        "revision": row.revision,
        "message": row.message,
        "author": row.author,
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
            return Err(AppError::Unavailable(format!(
                "workspace {workspace_id}: blob for {} is missing",
                row.path
            )));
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
    validate_commit_message(&req.message)?;
    validate_author(req.author.as_deref())?;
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
    let commit_id = local_commit_id(
        tenant,
        &meta.id,
        &branch_name,
        branch.head_commit.as_deref(),
        revision,
        &req.message,
        req.author.as_deref(),
    );
    let label = clip_chars(
        &format!(
            "git:{branch_name}:{}",
            &commit_id[..12.min(commit_id.len())]
        ),
        200,
    );
    sqlx::query(
        "UPDATE workspace_revisions SET label = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(revision)
    .bind(&label)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_git_commits
            (tenant_id, workspace_id, commit_id, branch, parent_commit, revision, message, author)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (workspace_id, commit_id) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&commit_id)
    .bind(&branch_name)
    .bind(branch.head_commit.as_deref())
    .bind(revision)
    .bind(&req.message)
    .bind(req.author.as_deref())
    .execute(&mut *tx)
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
        "revision": current_revision,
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
                    let commit: Option<CommitRow> = sqlx::query_as(
                        r#"
                        SELECT commit_id, branch, parent_commit, revision, message, author,
                               pushed_commit,
                               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
                        FROM workspace_git_commits
                        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3
                        "#,
                    )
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
        other => Err(git_invalid(format!(
            "branch operation {other:?} must be create, list or switch"
        ))),
    }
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
