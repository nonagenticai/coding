//! Is an imported tree really the tree of its commit?
//!
//! GitHub's tarball is `git archive` output: it leaves out submodules and `export-ignore` paths and
//! rewrites `export-subst` files, and the importer skips what a workspace cannot hold. Pushing such
//! a tree would delete the first group and commit the rewritten text of the second. Each import is
//! therefore compared once with the commit's own tree, and a push or delivery is refused while one
//! is different or cannot be compared. Reading, editing and running jobs are not affected.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::json;
use utoipa::ToSchema;

use crate::dev_container::git_checkout::GitTreeFile;
use crate::error::AppError;
use crate::workspace_git::{ListedLeaf, UpstreamRepo};

use super::state::{self, TreeSource};

/// Most differing paths that a check stores and a refusal names.
const MAX_NAMED_PATHS: usize = 50;
/// Stands in for the paths when GitHub does not list the whole tree.
const UNLISTED: &str = "(GitHub cut the file list of this commit, so the paths are not known)";

/// Why a push or delivery from this workspace is refused. Absent when nothing blocks it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ImportCheck {
    /// `incomplete`: push and delivery are refused. `unchecked`: the next push or delivery compares
    /// the import first.
    pub state: String,
    /// What that means for the caller.
    pub message: String,
    /// The imported commits concerned.
    pub commits: Vec<String>,
    /// Paths that are missing from the workspace or differ from the commit, at most 50.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// One imported commit and what is known about its files.
#[derive(sqlx::FromRow)]
struct Import {
    /// The revision that holds the imported files; `None` for a pin from before it was recorded.
    revision: Option<i64>,
    commit_id: String,
    repo: String,
    /// The revision is the whole commit, not a part of it below `root`.
    whole: bool,
    root: String,
    /// `None` = not compared yet.
    differs: Option<Vec<String>>,
}

async fn imports(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<Import>, AppError> {
    Ok(sqlx::query_as(
        r"
        WITH whole AS (
            SELECT 0::bigint AS revision, base_commit AS commit_id, base_repo AS repo
            FROM workspaces
            WHERE tenant_id = $1 AND id = $2::uuid AND base_kind = 'git'
              AND base_commit IS NOT NULL AND base_repo IS NOT NULL
            UNION
            SELECT revision, commit_id, upstream_repo
            FROM workspace_git_commits
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND upstream_repo IS NOT NULL
        ), imports AS (
            SELECT revision, commit_id, repo, true AS whole, ''::text AS root FROM whole
            UNION ALL
            SELECT revision, commit, repo, false, root
            FROM workspace_bases
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
              AND commit NOT IN (SELECT commit_id FROM whole)
        )
        SELECT i.revision, i.commit_id, i.repo, i.whole, i.root, c.differs
        FROM imports i
        LEFT JOIN workspace_git_import_checks c
          ON c.workspace_id = $2::uuid AND c.tenant_id = $1
         AND c.revision = i.revision AND c.commit_id = i.commit_id
        ORDER BY i.revision NULLS FIRST, i.commit_id
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(pool)
    .await?)
}

/// `100664` is an old spelling of a plain file.
fn plain_mode(mode: &str) -> &str {
    if mode == "100664" { "100644" } else { mode }
}

fn same(listed: &ListedLeaf, mode: &str, sha: &str) -> bool {
    plain_mode(&listed.mode) == mode && listed.sha == sha
}

/// The paths of a whole import that are not what the commit holds.
fn whole_differences(
    listing: &BTreeMap<String, ListedLeaf>,
    files: &[GitTreeFile],
) -> BTreeSet<String> {
    let stored: BTreeMap<&str, (&str, &str)> = files
        .iter()
        .map(|(path, mode, sha)| (path.as_str(), (*mode, sha.as_str())))
        .collect();
    let missing_or_changed = listing.iter().filter(|(path, listed)| {
        stored
            .get(path.as_str())
            .is_none_or(|(mode, sha)| !same(listed, mode, sha))
    });
    let added = stored
        .keys()
        .filter(|path| !listing.contains_key(**path))
        .map(|path| (*path).to_owned());
    missing_or_changed
        .map(|(path, _)| path.clone())
        .chain(added)
        .collect()
}

/// The paths that a partial import wrote and that are not what the commit holds. A file that was
/// there before and stayed the same was not written by it.
fn partial_differences(
    listing: &BTreeMap<String, ListedLeaf>,
    root: &str,
    before: &[GitTreeFile],
    files: &[GitTreeFile],
) -> BTreeSet<String> {
    let before: BTreeSet<&GitTreeFile> = before.iter().collect();
    files
        .iter()
        .filter(|file| !before.contains(file))
        .filter(|(path, mode, sha)| {
            let source = if root.is_empty() {
                Some(path.as_str())
            } else {
                path.strip_prefix(root)
                    .and_then(|rest| rest.strip_prefix('/'))
            };
            source
                .and_then(|source| listing.get(source))
                .is_none_or(|listed| !same(listed, mode, sha))
        })
        .map(|(path, _, _)| path.clone())
        .collect()
}

async fn stored_files(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(String, Vec<GitTreeFile>), AppError> {
    let rows =
        state::load_tree_meta(pool, tenant, workspace_id, TreeSource::Revision(revision)).await?;
    state::git_tree_entries_from_meta(&rows)
}

/// Compare one import with GitHub and store the answer.
async fn compare(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    import: &Import,
    revision: i64,
) -> Result<Vec<String>, AppError> {
    let (tree_sha, files) = stored_files(pool, tenant, workspace_id, revision).await?;
    let commit_tree = upstream.tree_of(&import.commit_id).await?;
    let mut differs: Vec<String> = if import.whole && tree_sha == commit_tree {
        Vec::new()
    } else {
        let (listing, truncated) = upstream.leaves(&commit_tree).await?;
        if truncated {
            vec![UNLISTED.to_owned()]
        } else if import.whole {
            whole_differences(&listing, &files).into_iter().collect()
        } else {
            let before = if revision > 0 {
                stored_files(pool, tenant, workspace_id, revision - 1)
                    .await?
                    .1
            } else {
                Vec::new()
            };
            partial_differences(&listing, &import.root, &before, &files)
                .into_iter()
                .collect()
        }
    };
    differs.truncate(MAX_NAMED_PATHS);
    sqlx::query(
        "INSERT INTO workspace_git_import_checks \
             (tenant_id, workspace_id, revision, commit_id, repo, whole, differs) \
         VALUES ($1, $2::uuid, $3, $4, $5, $6, $7) \
         ON CONFLICT (workspace_id, revision, commit_id) DO UPDATE SET differs = EXCLUDED.differs",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(&import.commit_id)
    .bind(&import.repo)
    .bind(import.whole)
    .bind(&differs)
    .execute(pool)
    .await?;
    Ok(differs)
}

/// Compare every import that has no answer yet. An import that cannot be compared now stays
/// unchecked; the last reason is returned with the imports.
async fn settle(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
) -> Result<(Vec<Import>, Option<AppError>), AppError> {
    let mut found = imports(pool, tenant, workspace_id).await?;
    let mut reason = None;
    for import in &mut found {
        let Some(revision) = import.revision else {
            continue;
        };
        if import.differs.is_some() || !upstream.is_repo(&import.repo) {
            continue;
        }
        match compare(pool, tenant, workspace_id, upstream, import, revision).await {
            Ok(differs) => import.differs = Some(differs),
            Err(error) => reason = Some(error),
        }
    }
    Ok((found, reason))
}

/// Record that the files of `revision` are exactly those of `commit_id`, inside the caller's
/// transaction. A delta fetch that started from a verified exact base and applied GitHub's own
/// changed-file list and blob ids builds an exact tree, so it records the check without a second
/// full-tree comparison.
///
/// # Errors
///
/// A database error.
pub(crate) async fn record_exact_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    commit_id: &str,
    repo: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_git_import_checks \
             (tenant_id, workspace_id, revision, commit_id, repo, whole, differs) \
         VALUES ($1, $2::uuid, $3, $4, $5, true, '{}') \
         ON CONFLICT (workspace_id, revision, commit_id) DO UPDATE SET differs = EXCLUDED.differs",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(commit_id)
    .bind(repo)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn verdict(imports: &[Import], recorded: Vec<String>) -> Option<ImportCheck> {
    let commits = |wanted: fn(&Import) -> bool| -> Vec<String> {
        let ids: BTreeSet<&String> = imports
            .iter()
            .filter(|import| wanted(import))
            .map(|import| &import.commit_id)
            .collect();
        ids.into_iter().cloned().collect()
    };
    if !recorded.is_empty() {
        return Some(ImportCheck {
            state: "incomplete".to_owned(),
            message: "these files are missing from the workspace or differ from the imported \
                      commit (submodules, files over the size limit, export attributes), so a push \
                      or delivery would delete or rewrite them and is refused; reading, editing \
                      and jobs still work"
                .to_owned(),
            commits: commits(|import| import.differs.as_ref().is_some_and(|d| !d.is_empty())),
            paths: recorded,
        });
    }
    let unchecked = commits(|import| import.differs.is_none());
    (!unchecked.is_empty()).then(|| ImportCheck {
        state: "unchecked".to_owned(),
        message: "the imported files were not compared with their commit yet; the next push or \
                  delivery does that first and is refused if they differ or cannot be compared"
            .to_owned(),
        commits: unchecked,
        paths: Vec::new(),
    })
}

/// Which imports matter to a publication.
#[derive(Clone, Copy)]
struct Scope<'a> {
    /// The repository published to; `None` = any.
    repo: Option<&'a str>,
    /// A push also carries the whole trees it took from other repositories.
    whole: bool,
}

impl Scope<'_> {
    const ANY: Scope<'static> = Scope {
        repo: None,
        whole: true,
    };

    fn covers(self, repo: &str, whole: bool) -> bool {
        self.repo.is_none_or(|own| own.eq_ignore_ascii_case(repo)) || (self.whole && whole)
    }
}

/// Every differing path on record, also for an import that a later one replaced.
async fn recorded_differences(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    scope: Scope<'_>,
) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String, bool, Vec<String>)> = sqlx::query_as(
        "SELECT repo, whole, differs FROM workspace_git_import_checks \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND cardinality(differs) > 0",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(pool)
    .await?;
    let paths: BTreeSet<String> = rows
        .into_iter()
        .filter(|(repo, whole, _)| scope.covers(repo, *whole))
        .flat_map(|(_, _, differs)| differs)
        .collect();
    Ok(paths.into_iter().take(MAX_NAMED_PATHS).collect())
}

/// What blocks a push or delivery from this workspace, from the records alone.
///
/// # Errors
///
/// A database error.
pub async fn status(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<ImportCheck>, AppError> {
    let imports = imports(pool, tenant, workspace_id).await?;
    let recorded = recorded_differences(pool, tenant, workspace_id, Scope::ANY).await?;
    Ok(verdict(&imports, recorded))
}

/// Compare the new imports of a workspace right after an import. GitHub not answering does not
/// fail the import: the next push asks again.
///
/// # Errors
///
/// A database error.
pub async fn after_import(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
) -> Result<Option<ImportCheck>, AppError> {
    let (imports, reason) = settle(pool, tenant, workspace_id, upstream).await?;
    if let Some(error) = reason {
        tracing::warn!(%error, workspace_id, "an imported tree could not be compared yet");
    }
    let recorded = recorded_differences(pool, tenant, workspace_id, Scope::ANY).await?;
    Ok(verdict(&imports, recorded))
}

/// Refuse to publish from a workspace whose imported files are not known to be their commits'.
/// A push carries every whole tree it was built on; a delivery (`push` false) only writes files of
/// the repository it goes to.
///
/// # Errors
///
/// `workspace_import_incomplete` or `workspace_import_unverified` (409), or a database error.
pub(crate) async fn ensure_exact(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    push: bool,
) -> Result<(), AppError> {
    let scope = Scope {
        repo: Some(upstream.name()),
        whole: push,
    };
    let (mut imports, reason) = settle(pool, tenant, workspace_id, upstream).await?;
    imports.retain(|import| scope.covers(&import.repo, import.whole));
    let recorded = recorded_differences(pool, tenant, workspace_id, scope).await?;
    let Some(check) = verdict(&imports, recorded) else {
        return Ok(());
    };
    if check.state == "incomplete" {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "workspace_import_incomplete",
            format!(
                "nothing was published: {} imported path(s) are missing from workspace \
                 {workspace_id} or differ from their commit, and publishing would delete or \
                 rewrite them: {}",
                check.paths.len(),
                check
                    .paths
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .with_details(json!({
            "paths": check.paths,
            "commits": check.commits,
            "hint": "this repository cannot be published from a workspace; make the change in a \
                     git clone",
        })));
    }
    let message = format!(
        "nothing was published: the imported files of workspace {workspace_id} could not be \
         compared with commit(s) {}{}",
        check.commits.join(", "),
        reason
            .as_ref()
            .map_or_else(String::new, |error| format!(" ({error})"))
    );
    let code = "workspace_import_unverified";
    let error = if reason.is_some() {
        AppError::coded_retryable(StatusCode::CONFLICT, code, message)
    } else {
        AppError::coded(StatusCode::CONFLICT, code, message)
    };
    Err(error.with_details(json!({
        "commits": check.commits,
        "hint": "try again; if it stays, open a new workspace from the repository and make the \
                 change there",
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(entries: &[(&str, &str, &str)]) -> BTreeMap<String, ListedLeaf> {
        entries
            .iter()
            .map(|(path, mode, sha)| {
                let leaf = ListedLeaf {
                    mode: (*mode).to_owned(),
                    sha: (*sha).to_owned(),
                    size: None,
                };
                ((*path).to_owned(), leaf)
            })
            .collect()
    }

    fn file(path: &str, sha: &str) -> GitTreeFile {
        (path.to_owned(), "100644", sha.to_owned())
    }

    fn paths(found: &BTreeSet<String>) -> Vec<&str> {
        found.iter().map(String::as_str).collect()
    }

    #[test]
    fn a_whole_import_names_missing_changed_and_extra_paths() {
        let listing = listing(&[
            ("a", "100644", "1"),
            ("old", "100664", "2"),
            ("sub", "160000", "3"),
            ("version", "100644", "4"),
        ]);
        let files = [
            file("a", "1"),
            file("old", "2"),
            file("version", "9"),
            file("x", "5"),
        ];
        assert_eq!(
            paths(&whole_differences(&listing, &files)),
            ["sub", "version", "x"]
        );
    }

    #[test]
    fn a_partial_import_answers_only_for_the_files_it_wrote() {
        let listing = listing(&[("a", "100644", "1"), ("b", "100644", "2")]);
        let before = [file("lib/a", "7"), file("own", "8")];
        let files = [file("lib/a", "7"), file("lib/b", "3"), file("own", "8")];
        assert_eq!(
            paths(&partial_differences(&listing, "lib", &before, &files)),
            ["lib/b"]
        );
    }
}
