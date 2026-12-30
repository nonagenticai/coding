//! The last head this workspace saw on each remote branch.
//!
//! A branch that no longer contains it was rewound, for example to take a secret out again. The
//! workspace still has the removed commits in its history, so a push that is a fast-forward for
//! GitHub would publish them a second time.

use crate::error::AppError;

/// The recorded head of `branch`, if the workspace ever saw one.
///
/// # Errors
///
/// A database error.
pub(crate) async fn seen(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    branch: &str,
) -> Result<Option<String>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT commit_id FROM workspace_git_remotes \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND branch = $4",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo.to_ascii_lowercase())
    .bind(branch)
    .fetch_optional(pool)
    .await?)
}

/// Record that `branch` is at `commit`. The caller has checked that nothing was rewound.
///
/// # Errors
///
/// A database error.
pub(crate) async fn saw(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    branch: &str,
    commit: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_git_remotes (tenant_id, workspace_id, repo, branch, commit_id) \
         VALUES ($1, $2::uuid, $3, $4, $5) \
         ON CONFLICT (workspace_id, repo, branch) DO UPDATE \
           SET commit_id = EXCLUDED.commit_id, updated_at = now()",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo.to_ascii_lowercase())
    .bind(branch)
    .bind(commit)
    .execute(pool)
    .await?;
    Ok(())
}
