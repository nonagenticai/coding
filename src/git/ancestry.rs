//! The workspace's view of the commit graph.
//!
//! Commits authored in a workspace carry all their parents, but a fetched upstream commit is only
//! the tip of a history the workspace does not store. The gap is closed with ancestor facts that
//! GitHub's compare API answered at fetch time (`workspace_git_ancestry`), so merge bases and
//! fast-forward checks see the real relation between local and remote commits.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::AppError;

use super::state::{CommitRow, commit_parents};

/// Commit id to the commits known to be reachable from it in one step (parents and recorded
/// ancestors).
#[derive(Debug, Clone, Default)]
pub(crate) struct History {
    edges: BTreeMap<String, BTreeSet<String>>,
}

impl History {
    /// The graph of the stored commits alone.
    pub(crate) fn from_commits(commits: &BTreeMap<String, CommitRow>) -> Self {
        let mut history = Self::default();
        for (id, row) in commits {
            for parent in commit_parents(row) {
                history.link(id, &parent);
            }
        }
        history
    }

    /// The graph of the stored commits plus the recorded ancestor facts.
    pub(crate) async fn load(
        pool: &sqlx::PgPool,
        tenant: &str,
        workspace_id: &str,
        commits: &BTreeMap<String, CommitRow>,
    ) -> Result<Self, AppError> {
        let mut history = Self::from_commits(commits);
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT descendant, ancestor FROM workspace_git_ancestry \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid",
        )
        .bind(tenant)
        .bind(workspace_id)
        .fetch_all(pool)
        .await?;
        for (descendant, ancestor) in rows {
            history.link(&descendant, &ancestor);
        }
        Ok(history)
    }

    /// Record that `ancestor` is reachable from `descendant`.
    pub(crate) fn link(&mut self, descendant: &str, ancestor: &str) {
        if descendant != ancestor {
            self.edges
                .entry(descendant.to_owned())
                .or_default()
                .insert(ancestor.to_owned());
        }
    }

    /// Every commit reachable from `start`, `start` included.
    pub(crate) fn ancestors(&self, start: &str) -> BTreeSet<String> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = vec![start.to_owned()];
        while let Some(id) = stack.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(next) = self.edges.get(&id) {
                stack.extend(next.iter().cloned());
            }
        }
        seen
    }

    /// Whether `ancestor` is `descendant` or reachable from it.
    pub(crate) fn is_ancestor(&self, ancestor: &str, descendant: &str) -> bool {
        self.ancestors(descendant).contains(ancestor)
    }

    /// Commits reachable from both.
    pub(crate) fn shared(&self, a: &str, b: &str) -> BTreeSet<String> {
        self.ancestors(a)
            .intersection(&self.ancestors(b))
            .cloned()
            .collect()
    }

    /// A best common ancestor: one that no other common ancestor descends from.
    pub(crate) fn merge_base(&self, a: &str, b: &str) -> Option<String> {
        let shared = self.shared(a, b);
        let mut covered: BTreeSet<&String> = BTreeSet::new();
        for id in &shared {
            // Everything strictly below a shared commit is a worse base than that commit.
            covered.extend(self.edges.get(id).into_iter().flatten());
        }
        shared.iter().find(|id| !covered.contains(id)).cloned()
    }
}

/// Store ancestor facts as `(descendant, ancestor)`.
///
/// # Errors
///
/// A database error.
pub(crate) async fn record_facts(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    facts: &BTreeSet<(String, String)>,
) -> Result<(), AppError> {
    if facts.is_empty() {
        return Ok(());
    }
    let (descendants, ancestors): (Vec<&str>, Vec<&str>) = facts
        .iter()
        .map(|(descendant, ancestor)| (descendant.as_str(), ancestor.as_str()))
        .unzip();
    sqlx::query(
        r"
        INSERT INTO workspace_git_ancestry (tenant_id, workspace_id, descendant, ancestor)
        SELECT $1, $2::uuid, t.descendant, t.ancestor
        FROM unnest($3::text[], $4::text[]) AS t(descendant, ancestor)
        ON CONFLICT (workspace_id, descendant, ancestor) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(&descendants)
    .bind(&ancestors)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::History;

    fn graph(edges: &[(&str, &str)]) -> History {
        let mut history = History::default();
        for (descendant, ancestor) in edges {
            history.link(descendant, ancestor);
        }
        history
    }

    #[test]
    fn merge_base_is_the_newest_shared_commit() {
        // a - b - ours, b - theirs
        let history = graph(&[("b", "a"), ("ours", "b"), ("theirs", "b")]);
        assert_eq!(history.merge_base("ours", "theirs").as_deref(), Some("b"));
        assert!(history.is_ancestor("a", "theirs"));
        assert!(!history.is_ancestor("ours", "theirs"));
    }

    #[test]
    fn a_recorded_ancestor_fact_connects_an_upstream_tip() {
        // `tip` was fetched with a parent the workspace does not store.
        let mut history = graph(&[("ours", "base"), ("tip", "unknown")]);
        assert_eq!(history.merge_base("ours", "tip"), None);
        history.link("tip", "base");
        assert_eq!(history.merge_base("ours", "tip").as_deref(), Some("base"));
    }

    #[test]
    fn a_merged_tip_becomes_the_next_merge_base() {
        let history = graph(&[
            ("ours", "base"),
            ("tip", "base"),
            ("merge", "ours"),
            ("merge", "tip"),
            ("tip2", "tip"),
        ]);
        assert_eq!(history.merge_base("merge", "tip2").as_deref(), Some("tip"));
    }
}
