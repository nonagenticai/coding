//! What the working files descend from.
//!
//! A branch pointer says nothing about the files: `git.branch` can move it, a restore goes back
//! behind it, and a fetch stores a tree nobody checked out. A delivery must know which commits the
//! files really contain, because it treats everything those commits hold and the files do not as a
//! change to publish. Revisions follow each other by number unless `workspace_git_lineage` says
//! otherwise.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use serde_json::json;

use crate::error::AppError;
use crate::workspace_store;

use super::ancestry::History;
use super::state::{commit_parents, creation_base, load_commits};

/// `revision` does not continue the revision before it: it holds the files of `follows`, or
/// starts anew. `commit` is a commit whose files it holds.
pub(crate) async fn jump(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    follows: Option<i64>,
    commit: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_git_lineage (tenant_id, workspace_id, revision, follows, commit_id) \
         VALUES ($1, $2::uuid, $3, $4, $5) \
         ON CONFLICT (workspace_id, revision) DO UPDATE \
           SET follows = EXCLUDED.follows, commit_id = EXCLUDED.commit_id",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(follows)
    .bind(commit)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// `revision` continues the one before it and also holds everything in `commit`.
pub(crate) async fn took_in(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    commit: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_git_lineage (tenant_id, workspace_id, revision, follows, commit_id) \
         VALUES ($1, $2::uuid, $3, $4, $5) \
         ON CONFLICT (workspace_id, revision) DO UPDATE SET commit_id = EXCLUDED.commit_id",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind((revision > 0).then_some(revision - 1))
    .bind(commit)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A merge or rebase wrote conflict markers into the files of `revision`.
pub(crate) async fn conflicted(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_git_conflicts (tenant_id, workspace_id, revision) \
         VALUES ($1, $2::uuid, $3) ON CONFLICT (workspace_id, revision) DO NOTHING",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The merge or rebase in progress was finished with the files of `revision`. An older, aborted
/// one is marked too; that changes nothing, because its files do not descend from `revision`.
pub(crate) async fn settled(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE workspace_git_conflicts SET settled = $3 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND settled IS NULL AND revision <= $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// One recorded deviation: revision, the revision it follows, the commit it took in.
type Step = (i64, Option<i64>, Option<String>);

/// The revisions that `at` descends from, as closed ranges, newest first. `steps` is ordered by
/// descending revision.
fn spans(steps: &[Step], at: i64) -> Vec<(i64, i64)> {
    let mut out = Vec::new();
    let mut top = at;
    loop {
        let jump = steps
            .iter()
            .find(|(revision, follows, _)| *revision <= top && *follows != Some(revision - 1));
        let Some((revision, follows, _)) = jump else {
            out.push((0, top));
            return out;
        };
        out.push((*revision, top));
        match follows {
            Some(next) if next < revision => top = *next,
            _ => return out,
        }
    }
}

fn within(spans: &[(i64, i64)], revision: i64) -> bool {
    spans
        .iter()
        .any(|(low, high)| (*low..=*high).contains(&revision))
}

/// Whether the workspace has an unresolved conflict in the descent of `at`: a
/// `workspace_git_conflicts` row whose `settled` revision did not finish in these files. A row
/// left by an aborted merge or rebase is not open, because its files jump behind the conflicted
/// revision and no longer descend from it.
pub(crate) async fn has_open_conflict(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    at: i64,
) -> Result<bool, AppError> {
    let steps: Vec<Step> = sqlx::query_as(
        "SELECT revision, follows, commit_id FROM workspace_git_lineage \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision <= $3 \
         ORDER BY revision DESC",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(at)
    .fetch_all(&mut *conn)
    .await?;
    let spans = spans(&steps, at);
    let conflicts: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT revision, settled FROM workspace_git_conflicts \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision <= $3 \
         ORDER BY revision DESC",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(at)
    .fetch_all(&mut *conn)
    .await?;
    Ok(conflicts.into_iter().any(|(revision, settled)| {
        within(&spans, revision) && !settled.is_some_and(|end| within(&spans, end))
    }))
}

/// What the files of one revision descend from.
#[derive(Debug, Default)]
pub(crate) struct Descent {
    spans: Vec<(i64, i64)>,
    commits: BTreeSet<String>,
    /// Every commit fetched from GitHub, and the graph they are in.
    upstream: BTreeSet<String>,
    history: History,
    /// The conflict that the files descend from, unless the merge or rebase was finished in them.
    unresolved: Option<i64>,
}

impl Descent {
    /// Whether the files continue those of `revision`.
    pub(crate) fn holds_revision(&self, revision: i64) -> bool {
        within(&self.spans, revision)
    }

    /// Whether the files took in `commit`.
    pub(crate) fn holds_commit(&self, commit: &str) -> bool {
        self.commits.contains(commit)
    }

    /// Refuse files that come from a merge or rebase that stopped at a conflict and was not
    /// finished in them: they hold conflict markers or only part of the work.
    ///
    /// # Errors
    ///
    /// `unresolved_conflict` (409).
    pub(crate) fn ensure_resolved(&self) -> Result<(), AppError> {
        let Some(revision) = self.unresolved else {
            return Ok(());
        };
        Err(AppError::coded(
            StatusCode::CONFLICT,
            "unresolved_conflict",
            format!(
                "these files come from revision {revision}, where a merge or rebase stopped at a \
                 conflict and was not finished, so they are not published or committed. Use a \
                 revision from before it, and run the merge or rebase again"
            ),
        )
        .with_details(json!({"conflict_revision": revision})))
    }

    /// The fetched commits below `head` that the files never took in, or lost in a restore.
    pub(crate) fn missing_upstream(&self, head: &str) -> Vec<String> {
        self.history
            .ancestors(head)
            .into_iter()
            .filter(|id| self.upstream.contains(id) && !self.commits.contains(id))
            .collect()
    }

    /// Read the descent of revision `at`.
    ///
    /// # Errors
    ///
    /// `workspace_not_found` (404) or a database error.
    pub(crate) async fn load(
        pool: &sqlx::PgPool,
        tenant: &str,
        workspace_id: &str,
        at: i64,
    ) -> Result<Self, AppError> {
        let meta = workspace_store::get(pool, tenant, workspace_id).await?;
        let steps: Vec<Step> = sqlx::query_as(
            "SELECT revision, follows, commit_id FROM workspace_git_lineage \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision <= $3 \
             ORDER BY revision DESC",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(at)
        .fetch_all(pool)
        .await?;
        let spans = spans(&steps, at);
        let conflicts: Vec<(i64, Option<i64>)> = sqlx::query_as(
            "SELECT revision, settled FROM workspace_git_conflicts \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision <= $3 \
             ORDER BY revision DESC",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(at)
        .fetch_all(pool)
        .await?;
        let unresolved = conflicts
            .into_iter()
            .find(|(revision, settled)| {
                within(&spans, *revision) && !settled.is_some_and(|end| within(&spans, end))
            })
            .map(|(revision, _)| revision);
        let commits = load_commits(pool, tenant, workspace_id).await?;
        let history = History::load(pool, tenant, workspace_id, &commits).await?;
        // A commit whose tree is in the files brings its whole history with it.
        let mut whole: BTreeSet<String> = steps
            .into_iter()
            .filter(|(revision, ..)| within(&spans, *revision))
            .filter_map(|(.., commit)| commit)
            .collect();
        if within(&spans, 0)
            && let Some(base) = creation_base(&meta)
        {
            whole.insert(base.to_owned());
        }
        let mut held: BTreeSet<String> = BTreeSet::new();
        for (id, row) in &commits {
            if !within(&spans, row.revision) {
                continue;
            }
            if row.upstream_repo.is_some() {
                whole.insert(id.clone());
                continue;
            }
            // A commit made here holds the files of its revision. Its first parent does not
            // follow from that: after a restore the files are older than the branch they were
            // committed on. A merged parent does.
            held.insert(id.clone());
            whole.extend(commit_parents(row).into_iter().skip(1));
        }
        for commit in &whole {
            if !held.contains(commit) {
                held.extend(history.ancestors(commit));
            }
        }
        let upstream = commits
            .into_iter()
            .filter(|(_, row)| row.upstream_repo.is_some())
            .map(|(id, _)| id)
            .collect();
        Ok(Self {
            spans,
            commits: held,
            upstream,
            history,
            unresolved,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revisions_follow_each_other_until_a_jump() {
        assert_eq!(spans(&[], 5), [(0, 5)]);
        // Revision 7 stored a fetched tree; 8 continues the files of 6.
        let fetched: Vec<Step> = vec![(8, Some(6), None), (7, None, Some("u".to_owned()))];
        assert_eq!(spans(&fetched, 9), [(8, 9), (0, 6)]);
        assert!(!within(&spans(&fetched, 9), 7));
        // A switch to the fetched commit holds that tree and nothing older.
        let mut switched: Vec<Step> = vec![(10, Some(7), None)];
        switched.extend(fetched);
        assert_eq!(spans(&switched, 12), [(10, 12), (7, 7)]);
    }

    #[test]
    fn taking_a_commit_in_keeps_the_earlier_revisions() {
        let merged: Vec<Step> = vec![(4, Some(3), Some("u".to_owned()))];
        assert_eq!(spans(&merged, 6), [(0, 6)]);
    }
}
