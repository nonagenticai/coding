//! The last head this workspace saw on each remote branch.
//!
//! A branch that no longer contains it was rewound, for example to take a secret out again. The
//! workspace still has the removed commits in its history, so a push that is a fast-forward for
//! GitHub would publish them a second time.
//!
//! The recorded head can be a commit the workspace does not store: another session's, or one that a
//! delivery made. A push then sees that the workspace's own commits were below it only through the
//! ancestor facts recorded with the head.

use std::collections::BTreeSet;

use crate::error::AppError;
use crate::workspace_git::{UpstreamRepo, is_commit_sha};

use super::ancestry::record_facts;

/// The branch that `git_ref` names, unless it is a commit id, a tag or `HEAD`.
fn named_branch(git_ref: &str) -> Option<&str> {
    let commit =
        (7..=40).contains(&git_ref.len()) && git_ref.bytes().all(|byte| byte.is_ascii_hexdigit());
    let name = git_ref
        .strip_prefix("refs/heads/")
        .or_else(|| git_ref.strip_prefix("heads/"))
        .unwrap_or(git_ref);
    (!commit && name != "HEAD" && !name.starts_with("refs/")).then_some(name)
}

/// The branches that `commit`, just read as `git_ref`, is the head of. Asked before anything is
/// stored, because a workspace without this record could bring removed commits back.
///
/// # Errors
///
/// GitHub does not answer.
pub(crate) async fn branches_of(
    upstream: &UpstreamRepo,
    git_ref: &str,
    commit: &str,
) -> Result<Vec<String>, AppError> {
    match named_branch(git_ref) {
        Some(branch) => Ok(vec![branch.to_owned()]),
        None => upstream.branches_at(commit).await,
    }
}

/// One remote-head fact a fetch or import is about to record.
#[derive(Debug, Clone)]
pub(crate) struct HeadWrite {
    pub(crate) repo: String,
    pub(crate) branch: String,
    pub(crate) commit: String,
    /// The recorded head below `commit` whose ancestry the branch continues.
    pub(crate) below: Vec<String>,
}

/// Work out which remote-head facts a fetch or import at `commit` records, asking GitHub the
/// rewound questions the decision needs. Nothing is written: [`apply_heads_tx`] writes the
/// answer inside the caller's transaction.
///
/// # Errors
///
/// GitHub does not answer, or a database error.
pub(crate) async fn plan_import(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    branches: &[String],
    commit: &str,
) -> Result<Vec<HeadWrite>, AppError> {
    let repo = upstream.name();
    let mut out = Vec::new();
    for branch in branches {
        let before = last_seen(pool, tenant, workspace_id, repo, branch).await?;
        let rewound = match before.as_deref() {
            Some(before) if before != commit => {
                upstream.merge_base(before, commit).await?.as_deref() != Some(before)
            }
            _ => false,
        };
        if !rewound {
            let below = before.as_deref().map(str::to_owned).into_iter().collect();
            out.push(HeadWrite {
                repo: repo.to_ascii_lowercase(),
                branch: branch.clone(),
                commit: commit.to_owned(),
                below,
            });
        }
    }
    Ok(out)
}

/// Write the planned remote-head facts and their ancestry inside the caller's transaction.
///
/// # Errors
///
/// A database error.
pub(crate) async fn apply_heads_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    heads: &[HeadWrite],
) -> Result<(), AppError> {
    for head in heads {
        let facts: BTreeSet<(String, String)> = head
            .below
            .iter()
            .filter(|id| **id != head.commit && is_commit_sha(id) && is_commit_sha(&head.commit))
            .map(|id| (head.commit.clone(), id.clone()))
            .collect();
        record_facts(&mut **tx, tenant, workspace_id, &facts).await?;
        sqlx::query(
            "INSERT INTO workspace_git_remotes (tenant_id, workspace_id, repo, branch, commit_id) \
             VALUES ($1, $2::uuid, $3, $4, $5) \
             ON CONFLICT (workspace_id, repo, branch) DO UPDATE \
               SET commit_id = EXCLUDED.commit_id, updated_at = now()",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(&head.repo)
        .bind(&head.branch)
        .bind(&head.commit)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Record that an import or fetch saw `branches` at `commit`. A branch that was rewound since the
/// workspace last saw it keeps its old record, so that the next push or delivery notices.
///
/// # Errors
///
/// GitHub does not answer, or a database error.
pub(crate) async fn saw_import(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    branches: &[String],
    commit: &str,
) -> Result<(), AppError> {
    let heads = plan_import(pool, tenant, workspace_id, upstream, branches, commit).await?;
    let mut tx = pool.begin().await?;
    apply_heads_tx(&mut tx, tenant, workspace_id, &heads).await?;
    tx.commit().await?;
    Ok(())
}

/// The last head this workspace saw on `branch`. Workspaces from before the heads were recorded
/// still know what they pushed there and which commit they started from. A pushed commit that is on
/// record was pushed to the branch it is recorded for, not to the one that shares the local name.
///
/// # Errors
///
/// A database error.
pub(crate) async fn last_seen(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    branch: &str,
) -> Result<Option<String>, AppError> {
    if let Some(seen) = seen(pool, tenant, workspace_id, repo, branch).await? {
        return Ok(Some(seen));
    }
    Ok(sqlx::query_scalar(
        "SELECT commit_id FROM ( \
             SELECT 0 AS rank, updated_at, pushed_commit AS commit_id \
             FROM workspace_git_branches \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND lower(base_repo) = $3 \
               AND name = $4 AND pushed_commit NOT IN ( \
                   SELECT commit_id FROM workspace_git_remotes \
                   WHERE tenant_id = $1 AND workspace_id = $2::uuid) \
             UNION ALL \
             SELECT 1, updated_at, base_commit FROM workspace_git_branches \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND lower(base_repo) = $3 \
               AND regexp_replace(base_ref, '^(refs/)?heads/', '') = $4 \
             UNION ALL \
             SELECT 2, updated_at, base_commit FROM workspaces \
             WHERE tenant_id = $1 AND id = $2::uuid AND lower(base_repo) = $3 \
               AND regexp_replace(base_ref, '^(refs/)?heads/', '') = $4 \
         ) AS known \
         WHERE commit_id ~ '^[0-9a-f]{40}$' \
         ORDER BY rank, updated_at DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo.to_ascii_lowercase())
    .bind(branch)
    .fetch_optional(pool)
    .await?)
}

/// The recorded head of `branch`, if the workspace ever saw one.
///
/// # Errors
///
/// A database error.
async fn seen(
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

/// Record that `branch` is at `commit`, and that the commits `below` are part of its history. The
/// caller has checked both.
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
    below: &[&str],
) -> Result<(), AppError> {
    let facts: BTreeSet<(String, String)> = below
        .iter()
        .filter(|id| **id != commit && is_commit_sha(id) && is_commit_sha(commit))
        .map(|id| (commit.to_owned(), (*id).to_owned()))
        .collect();
    let mut tx = pool.begin().await?;
    record_facts(&mut tx, tenant, workspace_id, &facts).await?;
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
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::named_branch;

    #[test]
    fn a_commit_id_or_tag_names_no_branch() {
        assert_eq!(named_branch("lane/unit"), Some("lane/unit"));
        assert_eq!(named_branch("refs/heads/lane/unit"), Some("lane/unit"));
        for other in ["HEAD", "refs/tags/v1", "deadbeef", &"a".repeat(40)] {
            assert_eq!(named_branch(other), None, "{other}");
        }
    }
}
