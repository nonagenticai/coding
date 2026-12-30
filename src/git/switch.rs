//! `git.branch switch`: check a branch out.
//!
//! Switching writes the branch's files, as git does. A pointer that moves alone would leave the
//! files of another commit under the branch, and the next commit, push or delivery would then undo
//! whatever the branch has and those files do not.

use crate::error::AppError;
use crate::workspace_store::WorkspaceMeta;

use super::fetch::{branch_tip, working_is_dirty};
use super::lineage;
use super::state::{
    BranchRow, TreeSource, branch_not_found, creation_base, get_branch, load_commits,
    lock_branch_tx, lock_checkout_tx, workspace_git_dirty,
};
use super::tree_rows;

/// Check `target` out and return the workspace revision afterwards. Uncommitted edits move along
/// when both branches have the same tree; otherwise the working tree must be clean.
///
/// # Errors
///
/// `operation_in_progress`, `workspace_git_dirty`, `revision_conflict` or `branch_moved` (409), or
/// a database error.
pub(super) async fn switch_branch(
    pool: &sqlx::PgPool,
    tenant: &str,
    meta: &WorkspaceMeta,
    current_branch: &str,
    target: &BranchRow,
) -> Result<i64, AppError> {
    let id = meta.id.as_str();
    let commits = load_commits(pool, tenant, id).await?;
    let creation = creation_base(meta);
    let target_tip = branch_tip(Some(target), creation, &commits)?;
    let current = get_branch(pool, tenant, id, current_branch)
        .await?
        .ok_or_else(|| branch_not_found(current_branch))?;
    let current_tip = branch_tip(Some(&current), creation, &commits)?;
    let mut tx = pool.begin().await?;
    let mut revision = lock_checkout_tx(
        &mut tx,
        tenant,
        id,
        Some(meta.revision),
        current_branch,
        None,
    )
    .await?;
    for branch in [&current, target] {
        let head = branch.head_commit.as_deref();
        lock_branch_tx(&mut tx, tenant, id, &branch.name, head).await?;
    }
    // A branch without any commit has no files of its own: the working files stay uncommitted.
    if let Some(tip) = target_tip.filter(|_| target.name != current_branch) {
        let wanted = tree_rows::load_revision(&mut tx, tenant, id, tip.revision).await?;
        let working = tree_rows::load_rows(&mut tx, tenant, id, TreeSource::Working).await?;
        let from_revision = current_tip.as_ref().map_or(0, |tip| tip.revision);
        let from = tree_rows::load_revision(&mut tx, tenant, id, from_revision).await?;
        let same_files = tree_rows::tree_change(&working, &wanted).is_empty()
            || tree_rows::tree_change(&from, &wanted).is_empty();
        if same_files {
            lineage::took_in(&mut tx, tenant, id, revision, &tip.commit).await?;
        } else {
            if working_is_dirty(&mut tx, tenant, id, current_tip.as_ref()).await? {
                return Err(workspace_git_dirty(id, "switching branches"));
            }
            (revision, _) =
                tree_rows::materialize_tx(&mut tx, tenant, id, &wanted, "restore", None).await?;
            let follows = Some(tip.revision);
            lineage::jump(&mut tx, tenant, id, revision, follows, Some(&tip.commit)).await?;
        }
    }
    sqlx::query(
        "UPDATE workspace_git_state SET current_branch = $3, updated_at = now() \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(id)
    .bind(&target.name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(revision)
}
