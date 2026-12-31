//! Fetch a ref from an allowlisted GitHub source repository into a workspace branch.
//!
//! The fetched commit is recorded under its real SHA with its real parents, and GitHub's compare
//! API tells how it relates to the commits the workspace already builds on. A branch only moves
//! when that is a fast-forward. When the histories diverged the branch and the working tree stay
//! as they are and the fetched commit becomes a merge or rebase source, so a later push carries
//! the upstream commit as a true ancestor.
//!
//! A fetch of a ref the branch already contains writes no tree at all. A fast-forward whose base
//! revision is verified exact is applied as a bounded delta: GitHub's compare list, the target
//! commit's tree leaves (for modes) and only the changed blobs, applied to the changed rows and
//! recorded as one sparse revision. Every fallback is the full tarball path. Everything that
//! mutates the workspace, its branches, commits and remote-head facts commits in one transaction,
//! so a failed or cancelled fetch leaves the workspace exactly as it was. The delta path reads
//! and downloads everything from GitHub before its transaction opens; the full-tarball fallback
//! and the merge-base snapshots stream their archive inside the recording transaction (as
//! before), and a stream failure rolls that transaction back.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::limits;
use crate::source_archive::SkippedEntry;
use crate::workspace::{SYMLINK_MODE, is_binary, safe_symlink_target, sha256_hex, validate_path};
use crate::workspace_git::{TarballStream, UpstreamCommit, UpstreamRepo, is_commit_sha};
use crate::workspace_store::{self, WorkspaceMeta};

use super::ancestry::{History, record_facts};
use super::state::{
    self, BranchRow, CommitRow, DEFAULT_BRANCH, GitFetchRequest, MAX_AUTHOR_BYTES,
    MAX_COMMIT_MESSAGE_BYTES, TreeSource, check_expected, clip_chars, commit_not_found,
    commit_parents, creation_base, current_branch_or_default, ensure_no_operation, get_branch,
    load_commits, revision_not_found, validate_branch_name, validate_ref_name, validate_repo,
    workspace_git_dirty,
};
use super::tree_rows::{self, RowFile, RowTree, TreeChange};
use super::{import_check, lineage, remote_heads};

/// Most compare requests one fetch may send. A workspace needs one per upstream line it builds on.
const MAX_COMPARES: usize = 32;
/// Most changed files a delta fetch applies; more than this uses the tarball path, which is also
/// how a compare list cut by GitHub is detected (GitHub caps it at 300).
const MAX_DELTA_FILES: usize = 200;
/// Most blob bytes a delta fetch downloads before falling back to the tarball path.
const MAX_DELTA_BYTES: usize = 64 * 1024 * 1024;
/// Longest sparse revision chain a delta may extend. At the bound a full manifest is written.
const MAX_SPARSE_CHAIN: i64 = 16;

/// The commit a branch stands on and the revision that holds its tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Tip {
    pub(super) commit: String,
    pub(super) revision: i64,
    /// The branch has no commit of its own yet and stands on the commit the workspace was
    /// created from.
    unborn: bool,
}

/// What a fetch does to its branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    /// The branch had no history; it now points at the fetched commit.
    Created,
    /// The branch was behind; it now points at the fetched commit.
    FastForward,
    /// The branch already contains the fetched commit.
    UpToDate,
    /// Both sides have commits the other lacks; the branch did not move.
    Diverged,
}

impl Relation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::FastForward => "fast_forward",
            Self::UpToDate => "up_to_date",
            Self::Diverged => "diverged",
        }
    }

    fn moves_branch(self) -> bool {
        matches!(self, Self::Created | Self::FastForward)
    }
}

pub(super) fn branch_tip(
    branch: Option<&BranchRow>,
    creation: Option<&str>,
    commits: &BTreeMap<String, CommitRow>,
) -> Result<Option<Tip>, AppError> {
    let Some(branch) = branch else {
        return Ok(None);
    };
    if let Some(head) = branch.head_commit.as_deref() {
        let row = commits.get(head).ok_or_else(|| commit_not_found(head))?;
        return Ok(Some(Tip {
            commit: head.to_owned(),
            revision: row.revision,
            unborn: false,
        }));
    }
    Ok(creation
        .filter(|base| branch.base_commit.as_deref() == Some(*base))
        .map(|base| Tip {
            commit: base.to_owned(),
            revision: 0,
            unborn: true,
        }))
}

/// The branch row a first git operation creates for the workspace's default branch.
fn default_branch_row(meta: &WorkspaceMeta, name: &str) -> BranchRow {
    let git = meta.base_kind == "git";
    let (base_repo, base_ref, base_commit) = if git {
        (
            meta.base_repo.clone(),
            meta.base_ref.clone(),
            meta.base_commit.clone(),
        )
    } else {
        (None, None, None)
    };
    BranchRow {
        name: name.to_owned(),
        head_commit: None,
        base_repo,
        base_ref,
        base_commit,
        pushed_commit: None,
        pushed_revision: None,
        pushed_at: None,
        created_at: String::new(),
        updated_at: String::new(),
    }
}

fn relate(
    history: &History,
    tip: Option<&Tip>,
    fetched: &str,
    keeps_unrelated_files: bool,
) -> Relation {
    match tip {
        Some(tip) if tip.commit == fetched => Relation::UpToDate,
        Some(tip) if history.is_ancestor(fetched, &tip.commit) => Relation::UpToDate,
        Some(tip) if history.is_ancestor(&tip.commit, fetched) => Relation::FastForward,
        Some(_) => Relation::Diverged,
        None if keeps_unrelated_files => Relation::Diverged,
        None => Relation::Created,
    }
}

/// The commits below `tips` that GitHub may know: upstream commits, ids the workspace has no row
/// for, and local commits that were pushed. Only the newest of each line is kept, because its
/// answer covers everything beneath it.
fn known_upstream(
    commits: &BTreeMap<String, CommitRow>,
    history: &History,
    tips: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut pushed: BTreeSet<String> = BTreeSet::new();
    let mut upstream: BTreeSet<String> = BTreeSet::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = tips.iter().cloned().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(row) = commits.get(&id).filter(|row| row.upstream_repo.is_none()) else {
            if is_commit_sha(&id) {
                upstream.insert(id);
            }
            continue;
        };
        if row.pushed_commit.as_deref() == Some(id.as_str()) {
            pushed.insert(id);
        }
        stack.extend(commit_parents(row));
    }
    let mut out = newest(history, &pushed);
    out.append(&mut newest(history, &upstream));
    out
}

/// The members of `ids` that no other member descends from.
fn newest(history: &History, ids: &BTreeSet<String>) -> BTreeSet<String> {
    ids.iter()
        .filter(|id| {
            !ids.iter()
                .any(|other| other != *id && history.is_ancestor(id, other))
        })
        .cloned()
        .collect()
}

/// Ask GitHub how `fetched` relates to the upstream commits below `tips` and add the answers to
/// `history`. Returns the new ancestor facts as `(descendant, ancestor)`. Past [`MAX_COMPARES`]
/// requests it fails when `required`, and otherwise keeps what it learned.
async fn connect(
    upstream: &UpstreamRepo,
    commits: &BTreeMap<String, CommitRow>,
    history: &mut History,
    tips: &BTreeSet<String>,
    fetched: &str,
    required: bool,
) -> Result<BTreeSet<(String, String)>, AppError> {
    let mut facts: BTreeSet<(String, String)> = BTreeSet::new();
    let mut bases: BTreeSet<String> = BTreeSet::new();
    let mut compares = 0usize;
    for known in known_upstream(commits, history, tips) {
        if history.is_ancestor(&known, fetched) || history.is_ancestor(fetched, &known) {
            continue;
        }
        if compares >= MAX_COMPARES {
            if !required {
                break;
            }
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "workspace_git_history_too_wide",
                format!(
                    "the branch builds on more than {MAX_COMPARES} separate upstream lines; \
                     create a new workspace from the current upstream"
                ),
            ));
        }
        compares += 1;
        let Some(base) = upstream.merge_base(&known, fetched).await? else {
            continue;
        };
        for side in [known.as_str(), fetched] {
            if side != base {
                history.link(side, &base);
                facts.insert((side.to_owned(), base.clone()));
            }
        }
        bases.insert(base);
    }
    // Two lines can meet the fetched commit at different points. Order those points, so the
    // newest one is picked as the merge base.
    let bases: Vec<String> = bases.into_iter().collect();
    for (index, left) in bases.iter().enumerate() {
        for right in &bases[index + 1..] {
            if history.is_ancestor(left, right) || history.is_ancestor(right, left) {
                continue;
            }
            if compares >= MAX_COMPARES {
                return Ok(facts);
            }
            compares += 1;
            let Some(base) = upstream.merge_base(left, right).await? else {
                continue;
            };
            for side in [left, right] {
                if *side != base {
                    history.link(side, &base);
                    facts.insert((side.clone(), base.clone()));
                }
            }
        }
    }
    Ok(facts)
}

/// Where an upstream commit was fetched from.
#[derive(Clone, Copy)]
struct Origin<'a> {
    repo: &'a str,
    git_ref: &'a str,
    branch: &'a str,
}

/// Insert the row of an upstream commit whose tree is recorded at `revision`.
async fn insert_upstream_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    commit: &UpstreamCommit,
    origin: Origin<'_>,
    revision: i64,
) -> Result<(), AppError> {
    let clean = |text: &str, limit: usize| clip_chars(text.replace('\0', " ").trim(), limit);
    let message = commit
        .message
        .as_deref()
        .map(|message| clean(message, MAX_COMMIT_MESSAGE_BYTES))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| format!("fetch {}@{}", origin.repo, origin.git_ref));
    let person = |label: Option<&str>| {
        label
            .map(|label| clean(label, MAX_AUTHOR_BYTES))
            .filter(|label| !label.is_empty())
    };
    sqlx::query(
        r"
        INSERT INTO workspace_git_commits
            (tenant_id, workspace_id, commit_id, branch, parent_commit, parents, revision,
             message, author, committer, trailers, created_at, upstream_repo, upstream_ref)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, '[]'::jsonb,
                CASE WHEN pg_input_is_valid($11::text, 'timestamptz')
                     THEN $11::text::timestamptz ELSE now() END,
                $12, $13)
        ON CONFLICT (workspace_id, commit_id) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(&commit.sha)
    .bind(origin.branch)
    .bind(commit.parents.first())
    .bind(json!(commit.parents))
    .bind(revision)
    .bind(&message)
    .bind(person(commit.author.as_deref()))
    .bind(person(commit.committer.as_deref()))
    .bind(commit.committed_at.as_deref())
    .bind(origin.repo)
    .bind(origin.git_ref)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Whether the workspace's current files differ from the tree of `tip`'s revision. Computed
/// inside Postgres, so no tree rows travel to the service.
///
/// A full-manifest revision (`base_revision IS NULL`) is compared with
/// `workspace_revision_files` directly; only a sparse revision calls
/// `workspace_revision_tree`. The two cases are separate queries so a full manifest never
/// evaluates the resolver; an unknown revision other than 0 is `revision_not_found`. The
/// comparison is a FULL OUTER JOIN so the planner hashes both sides: a LEFT JOIN with an `OR`
/// filter over materialized CTEs degraded to a nested loop over both 30k-row sides whenever the
/// table statistics were not analysed yet.
#[allow(clippy::too_many_lines)] // reason: two explicit query texts keep the resolver off full manifests.
pub(super) async fn working_is_dirty(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    tip: Option<&Tip>,
) -> Result<bool, AppError> {
    let revision = tip.map_or(0, |tip| tip.revision);
    let base_revision: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT base_revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(base_revision) = base_revision else {
        if revision == 0 {
            let dirty: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM workspace_files \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid)",
            )
            .bind(tenant)
            .bind(workspace_id)
            .fetch_one(&mut *conn)
            .await?;
            return Ok(dirty);
        }
        return Err(revision_not_found(workspace_id, revision));
    };
    let sql = if base_revision.is_some() {
        r"
        WITH rev AS MATERIALIZED (
            SELECT t.path, t.sha256, t.mode
            FROM workspace_revision_tree($1, $2::uuid, $3) t
        ),
        working AS MATERIALIZED (
            SELECT path, sha256, mode FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
        )
        SELECT EXISTS (
            SELECT 1 FROM working w
            FULL OUTER JOIN rev r ON r.path = w.path
            WHERE w.path IS NULL OR r.path IS NULL
               OR w.sha256 IS DISTINCT FROM r.sha256
               OR w.mode IS DISTINCT FROM r.mode
        )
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
        )
        SELECT EXISTS (
            SELECT 1 FROM working w
            FULL OUTER JOIN rev r ON r.path = w.path
            WHERE w.path IS NULL OR r.path IS NULL
               OR w.sha256 IS DISTINCT FROM r.sha256
               OR w.mode IS DISTINCT FROM r.mode
        )
        "
    };
    let dirty: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(workspace_id)
        .bind(revision)
        .fetch_one(&mut *conn)
        .await?;
    Ok(dirty)
}

/// Point `branch` at the fetched commit, creating it when needed, and refuse if it moved since
/// this fetch read it.
async fn move_branch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    seen: Option<&BranchRow>,
    origin: Origin<'_>,
    commit: &str,
) -> Result<(), AppError> {
    let moved = if let Some(seen) = seen {
        sqlx::query(
            r"
            UPDATE workspace_git_branches
            SET head_commit = $4, base_repo = $5, base_ref = $6, base_commit = $4,
                updated_at = now()
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
              AND head_commit IS NOT DISTINCT FROM $7
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(origin.branch)
        .bind(commit)
        .bind(origin.repo)
        .bind(origin.git_ref)
        .bind(seen.head_commit.as_deref())
        .execute(&mut **tx)
        .await?
    } else {
        sqlx::query(
            r"
            INSERT INTO workspace_git_branches
                (tenant_id, workspace_id, name, head_commit, base_repo, base_ref, base_commit)
            VALUES ($1, $2::uuid, $3, $4, $5, $6, $4)
            ON CONFLICT (workspace_id, name) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(origin.branch)
        .bind(commit)
        .bind(origin.repo)
        .bind(origin.git_ref)
        .execute(&mut **tx)
        .await?
    };
    if moved.rows_affected() == 1 {
        return Ok(());
    }
    Err(AppError::coded_retryable(
        StatusCode::CONFLICT,
        "branch_moved",
        format!(
            "branch {:?} changed while its fetch was running; fetch again",
            origin.branch
        ),
    ))
}

/// A bounded delta from one exact base revision to a fetched commit, ready to apply inside the
/// recording transaction. All GitHub reads already happened.
struct DeltaPlan {
    /// The commit the delta was computed over (the tree of `base_revision`).
    base_commit: String,
    /// The revision that holds the tree of the compare base commit.
    base_revision: i64,
    /// Changed paths and their new rows; only paths whose row really changes.
    rows: RowTree,
    /// Paths the new tree no longer carries.
    removed: Vec<String>,
    /// New blob content by sha256, to store inside the transaction.
    blobs: BTreeMap<String, Vec<u8>>,
    /// Paths the new tree adds to the base (the base's deletion-candidate set grows by these).
    base_added: Vec<String>,
    /// The counts of the change by kind.
    change: TreeChange,
}

/// How one path of GitHub's compare list changed.
enum ChangeKind {
    Added,
    Modified,
    Removed,
    Renamed { from: String },
}

/// One file of the base revision's tree, when it is under the change.
#[derive(Debug, Clone, sqlx::FromRow)]
struct BaseRow {
    path: String,
    sha256: String,
    size: i64,
    mode: i32,
    is_binary: bool,
    git_sha1: Option<String>,
}

/// Whether the workspace's recorded tree at `revision` is verified to be exactly the tree of
/// `commit_id`.
async fn base_is_exact(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    commit_id: &str,
) -> Result<bool, AppError> {
    let exact: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM workspace_git_import_checks \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3 \
           AND commit_id = $4 AND whole AND cardinality(differs) = 0",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(commit_id)
    .fetch_optional(pool)
    .await?;
    Ok(exact.is_some())
}

/// The length of the sparse revision chain ending at `revision` (a full manifest has length 1).
async fn revision_chain_depth(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<i64, AppError> {
    let depth: Option<i64> = sqlx::query_scalar(
        r"
        WITH RECURSIVE chain(revision, depth) AS (
            SELECT revision, 1::bigint FROM workspace_revisions
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3
            UNION ALL
            SELECT r.base_revision, c.depth + 1
            FROM chain c
            JOIN workspace_revisions r
              ON r.tenant_id = $1 AND r.workspace_id = $2::uuid AND r.revision = c.revision
            WHERE r.base_revision IS NOT NULL AND c.depth < 1000
        )
        SELECT max(depth) FROM chain
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .fetch_one(pool)
    .await?;
    Ok(depth.unwrap_or(0))
}

fn store_mode(git_mode: &str) -> Option<i32> {
    match git_mode {
        "100644" => Some(0o644),
        "100755" => Some(0o755),
        "120000" => Some(SYMLINK_MODE),
        _ => None,
    }
}

fn parse_changes(files: &[crate::workspace_git::ChangedFile]) -> Option<Vec<(String, ChangeKind)>> {
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let kind = match file.status.as_str() {
            "added" => ChangeKind::Added,
            "modified" | "changed" => ChangeKind::Modified,
            "removed" => ChangeKind::Removed,
            "renamed" => ChangeKind::Renamed {
                from: file.previous_path.clone()?,
            },
            _ => return None,
        };
        out.push((file.path.clone(), kind));
    }
    Some(out)
}

/// Try to build a bounded delta from the exact `base_revision` (the tree of `base_commit`) to
/// `fetched`. Returns `Ok(None)` whenever the delta is not strictly safe or bounded: GitHub did
/// not list the change completely, the change is large, an entry is unsupported, the base chain
/// is long, or GitHub errored while reading the change; the caller then uses the tarball path.
#[allow(clippy::too_many_arguments)] // reason: a bounded read of one upstream change.
#[allow(clippy::too_many_lines)] // reason: one bounded compare, tree listing and blob application.
async fn try_delta(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    base_commit: &str,
    base_revision: i64,
    fetched: &str,
) -> Result<Option<DeltaPlan>, AppError> {
    let depth = revision_chain_depth(pool, tenant, workspace_id, base_revision).await?;
    if depth >= MAX_SPARSE_CHAIN {
        tracing::info!(
            workspace_id,
            depth,
            "the sparse revision chain is at its bound; fetching the tree"
        );
        return Ok(None);
    }
    let files = match upstream.compare_files(base_commit, fetched).await {
        Ok(Some(files)) => files,
        Ok(None) => {
            tracing::info!(
                workspace_id,
                "GitHub returned no usable compare list; fetching the tree"
            );
            return Ok(None);
        }
        Err(error) => {
            tracing::warn!(%error, workspace_id, "comparing for a delta fetch failed; fetching the tree");
            return Ok(None);
        }
    };
    if files.len() > MAX_DELTA_FILES {
        tracing::info!(
            workspace_id,
            changed = files.len(),
            "too many changed files for a delta fetch; fetching the tree"
        );
        return Ok(None);
    }
    let Some(changes) = parse_changes(&files) else {
        tracing::info!(
            workspace_id,
            "an unsupported compare status; fetching the tree"
        );
        return Ok(None);
    };
    for (path, kind) in &changes {
        if validate_path(path).is_err() {
            tracing::info!(
                workspace_id,
                path,
                "an invalid path in the compare list; fetching the tree"
            );
            return Ok(None);
        }
        if let ChangeKind::Renamed { from } = kind
            && validate_path(from).is_err()
        {
            tracing::info!(
                workspace_id,
                path = from.as_str(),
                "an invalid previous path in the compare list; fetching the tree"
            );
            return Ok(None);
        }
    }
    let tree_sha = match upstream.tree_of(fetched).await {
        Ok(sha) => sha,
        Err(error) => {
            tracing::warn!(%error, workspace_id, "reading the fetched tree id failed; fetching the tree");
            return Ok(None);
        }
    };
    let (leaves, truncated) = match upstream.leaves(&tree_sha).await {
        Ok(listing) => listing,
        Err(error) => {
            tracing::warn!(%error, workspace_id, "reading the fetched tree failed; fetching the tree");
            return Ok(None);
        }
    };
    if truncated {
        tracing::info!(
            workspace_id,
            "GitHub cut the fetched tree listing; fetching the tree"
        );
        return Ok(None);
    }
    // The delta writes the fetched commit's whole tree: refuse it here when that tree is over a
    // workspace cap or an entry has no declared size to check, so the tarball path classifies
    // the same tree (and its skipped entries) before anything is written.
    let mut total_bytes: u64 = 0;
    for (path, leaf) in &leaves {
        let Some(size) = leaf.size else {
            tracing::info!(
                workspace_id,
                path,
                "a tree entry carries no size; fetching the tree"
            );
            return Ok(None);
        };
        total_bytes = total_bytes.saturating_add(size);
    }
    if leaves.len() > limits::MAX_ENTRIES || total_bytes > limits::MAX_WORKSPACE_BYTES {
        tracing::info!(
            workspace_id,
            files = leaves.len(),
            bytes = total_bytes,
            "the fetched tree is over a workspace cap; fetching the tree"
        );
        return Ok(None);
    }
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut rename_source: BTreeMap<String, String> = BTreeMap::new();
    for (path, kind) in &changes {
        touched.insert(path.clone());
        if let ChangeKind::Renamed { from } = kind {
            touched.insert(from.clone());
            rename_source.insert(path.clone(), from.clone());
        }
    }
    if touched.is_empty() {
        return Ok(Some(DeltaPlan {
            base_commit: base_commit.to_owned(),
            base_revision,
            rows: RowTree::new(),
            removed: Vec::new(),
            blobs: BTreeMap::new(),
            base_added: Vec::new(),
            change: TreeChange::default(),
        }));
    }
    let touched_paths: Vec<String> = touched.iter().cloned().collect();
    let base_rows: Vec<BaseRow> = sqlx::query_as(
        r"
        SELECT f.path, f.sha256, f.size, f.mode, f.is_binary,
               COALESCE(b.git_sha1, coding_git_blob_sha1(b.bytes)) AS git_sha1
        FROM workspace_revision_tree($1, $2::uuid, $3) f
        LEFT JOIN workspace_blobs b ON b.tenant_id = $1 AND b.sha256 = f.sha256
        WHERE f.path = ANY($4)
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(base_revision)
    .bind(&touched_paths)
    .fetch_all(pool)
    .await?;
    let base_rows: BTreeMap<String, BaseRow> = base_rows
        .into_iter()
        .map(|row| (row.path.clone(), row))
        .collect();
    let mut rows: RowTree = BTreeMap::new();
    let mut removed: Vec<String> = Vec::new();
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut base_added: Vec<String> = Vec::new();
    let mut fetched_by_git: BTreeMap<String, RowFile> = BTreeMap::new();
    let mut change = TreeChange::default();
    let mut downloaded_bytes = 0usize;
    for path in &touched {
        let base = base_rows.get(path);
        let Some(leaf) = leaves.get(path) else {
            if base.is_some() {
                removed.push(path.clone());
                change.removed += 1;
            }
            continue;
        };
        let Some(mode) = store_mode(&leaf.mode) else {
            tracing::info!(workspace_id, path, mode = %leaf.mode, "an unsupported tree mode; fetching the tree");
            return Ok(None);
        };
        if let Some(base) = base
            && base.mode == mode
            && base.git_sha1.as_deref() == Some(leaf.sha.as_str())
        {
            continue;
        }
        let row = if let Some(base) = base
            && base.git_sha1.as_deref() == Some(leaf.sha.as_str())
        {
            RowFile {
                sha256: base.sha256.clone(),
                size: base.size,
                mode,
                binary: base.is_binary,
            }
        } else if let Some(source) = rename_source.get(path).and_then(|from| base_rows.get(from))
            && source.git_sha1.as_deref() == Some(leaf.sha.as_str())
        {
            RowFile {
                sha256: source.sha256.clone(),
                size: source.size,
                mode,
                binary: source.is_binary,
            }
        } else if let Some(known) = fetched_by_git.get(&leaf.sha) {
            RowFile {
                mode,
                ..known.clone()
            }
        } else {
            if let Some(size) = leaf.size {
                if !limits::file_fits(size) {
                    tracing::info!(
                        workspace_id,
                        path,
                        size,
                        "a changed file is over the per-file cap; fetching the tree"
                    );
                    return Ok(None);
                }
                if downloaded_bytes.saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
                    > MAX_DELTA_BYTES
                {
                    tracing::info!(
                        workspace_id,
                        "the delta would be over the byte cap; fetching the tree"
                    );
                    return Ok(None);
                }
            }
            let data = match upstream.blob(&leaf.sha).await {
                Ok(data) => data,
                Err(error) => {
                    tracing::warn!(%error, workspace_id, path, "a delta blob could not be read; fetching the tree");
                    return Ok(None);
                }
            };
            if data.len() > limits::MAX_FILE_BYTES_USIZE {
                tracing::info!(
                    workspace_id,
                    path,
                    bytes = data.len(),
                    "a delta blob is over the per-file cap; fetching the tree"
                );
                return Ok(None);
            }
            if crate::dev_container::git_checkout::object_sha_hex("blob", &data) != leaf.sha {
                tracing::warn!(
                    workspace_id,
                    path,
                    "a delta blob did not match its git id; fetching the tree"
                );
                return Ok(None);
            }
            downloaded_bytes = downloaded_bytes.saturating_add(data.len());
            if downloaded_bytes > MAX_DELTA_BYTES {
                tracing::info!(
                    workspace_id,
                    "the delta is over the byte cap; fetching the tree"
                );
                return Ok(None);
            }
            let sha256 = sha256_hex(&data);
            let binary = mode != SYMLINK_MODE && is_binary(&data);
            let row = RowFile {
                sha256: sha256.clone(),
                size: i64::try_from(data.len()).unwrap_or(i64::MAX),
                mode,
                binary,
            };
            blobs.insert(sha256, data);
            fetched_by_git.insert(leaf.sha.clone(), row.clone());
            row
        };
        // A symlink's blob is its target text, and its safety depends on the link's own path.
        // Re-check it here (the tarball path does the same after stripping the archive root);
        // when the target bytes are not in hand the delta refuses the path and the tarball path
        // classifies it.
        if row.mode == SYMLINK_MODE {
            let target = blobs
                .get(&row.sha256)
                .map(Vec::as_slice)
                .and_then(|data| std::str::from_utf8(data).ok());
            if !target.is_some_and(|target| safe_symlink_target(path, target)) {
                tracing::info!(
                    workspace_id,
                    path,
                    "a symlink target is unsafe or unavailable; fetching the tree"
                );
                return Ok(None);
            }
        }
        if base.is_some() {
            change.modified += 1;
        } else {
            change.added += 1;
            base_added.push(path.clone());
        }
        rows.insert(path.clone(), row);
    }
    removed.sort();
    base_added.sort();
    Ok(Some(DeltaPlan {
        base_commit: base_commit.to_owned(),
        base_revision,
        rows,
        removed,
        blobs,
        base_added,
        change,
    }))
}

/// What the recording transaction of a fetch did.
struct Recorded {
    revision: Option<i64>,
    downloaded: usize,
    checked_out: Option<TreeChange>,
    skipped: Vec<SkippedEntry>,
    /// The workspace revision after the transaction, and the working tree's size.
    final_revision: i64,
    files: i64,
    bytes: i64,
}

/// Everything [`record`] needs that was decided before the transaction. The delta path's GitHub
/// reads and blob downloads all happened before the transaction opens; the fallback tarball
/// stream and the merge-base streams are opened before it but their bodies are consumed inside
/// the transaction (a `TarballStream` is a bounded channel over the download), so a stream
/// failure rolls the whole transaction back.
struct Prepared {
    fetched_stream: Option<TarballStream>,
    merge_bases: Vec<(UpstreamCommit, TarballStream)>,
    delta: Option<DeltaPlan>,
    heads: Vec<remote_heads::HeadWrite>,
}

/// Everything [`record`] needs about the fetch that came from the plan.
struct Plan<'a> {
    meta: &'a WorkspaceMeta,
    current_branch: &'a str,
    commit: &'a UpstreamCommit,
    origin: Origin<'a>,
    relation: Relation,
    /// The tree of the fetched commit, when a revision already holds it.
    stored: Option<i64>,
    has_row: bool,
    facts: &'a BTreeSet<(String, String)>,
    target: Option<&'a BranchRow>,
    current_tip: Option<&'a Tip>,
    /// Check out the fetched commit.
    checkout: bool,
    /// Check out this revision instead: the branch already contains the fetched commit.
    checkout_head: Option<i64>,
    switch: bool,
}

#[allow(clippy::too_many_lines)] // reason: one transaction, in the order the checks need.
async fn record(
    pool: &sqlx::PgPool,
    tenant: &str,
    plan: &Plan<'_>,
    prepared: Prepared,
    expected: Option<i64>,
) -> Result<Recorded, AppError> {
    let id = plan.meta.id.as_str();
    let store = plan.relation != Relation::UpToDate;
    let Prepared {
        fetched_stream,
        merge_bases,
        delta,
        heads,
    } = prepared;
    let mut tx = pool.begin().await?;
    tree_rows::lock_blobs_tx(&mut tx).await?;
    state::ensure_state_tx(&mut tx, tenant, plan.meta).await?;
    let mut revision =
        state::lock_checkout_tx(&mut tx, tenant, id, expected, plan.current_branch, None).await?;
    let mut out = Recorded {
        revision: plan.stored,
        downloaded: 0,
        checked_out: None,
        skipped: Vec::new(),
        final_revision: revision,
        files: 0,
        bytes: 0,
    };
    // The merge-base trees of a diverged fetch are stored in this same transaction, so a failure
    // leaves no snapshot behind.
    for (commit, stream) in merge_bases {
        let (tree, _skipped) = tree_rows::store_stream_tx(&mut tx, tenant, stream).await?;
        let tree_revision = tree_rows::snapshot_tx(&mut tx, tenant, id, &tree, None).await?;
        insert_upstream_tx(&mut tx, tenant, id, &commit, plan.origin, tree_revision).await?;
        revision = tree_revision + 1;
    }
    let mut base_entry_delta: Option<(String, Vec<String>, Vec<String>)> = None;
    if let Some(delta) = delta {
        let DeltaPlan {
            base_commit,
            base_revision,
            rows,
            removed,
            blobs,
            base_added,
            change,
        } = delta;
        if plan.checkout {
            // A fast-forward of the checked-out branch: the working files change by the delta and
            // the new revision is a sparse manifest over the previous workspace revision.
            if working_is_dirty(&mut tx, tenant, id, plan.current_tip).await? {
                return Err(workspace_git_dirty(
                    id,
                    "fetching into the checked-out branch",
                ));
            }
            if !blobs.is_empty() {
                tree_rows::put_blobs_tx(&mut tx, tenant, &blobs).await?;
            }
            tree_rows::write_working_delta_tx(&mut tx, tenant, id, &rows, &removed).await?;
            let new_revision = revision + 1;
            tree_rows::insert_sparse_revision_tx(
                &mut tx,
                tenant,
                id,
                new_revision,
                "import",
                Some(revision),
                &rows,
                &removed,
            )
            .await?;
            tree_rows::set_workspace_revision_tx(&mut tx, tenant, id, new_revision).await?;
            out.revision = Some(new_revision);
            out.checked_out = Some(change);
            lineage::took_in(&mut tx, tenant, id, new_revision, &plan.commit.sha).await?;
            base_entry_delta = Some((base_commit, base_added, removed));
        } else {
            // A fast-forward of another branch: its commit takes a sparse revision over the
            // branch tip's tree, and the workspace revision advances by a zero-row alias of its
            // unchanged working tree.
            if !blobs.is_empty() {
                tree_rows::put_blobs_tx(&mut tx, tenant, &blobs).await?;
            }
            let tree_revision = revision + 1;
            tree_rows::insert_sparse_revision_tx(
                &mut tx,
                tenant,
                id,
                tree_revision,
                "snapshot",
                Some(base_revision),
                &rows,
                &removed,
            )
            .await?;
            let alias_revision = tree_revision + 1;
            tree_rows::insert_sparse_revision_tx(
                &mut tx,
                tenant,
                id,
                alias_revision,
                "snapshot",
                Some(revision),
                &RowTree::new(),
                &[],
            )
            .await?;
            tree_rows::set_workspace_revision_tx(&mut tx, tenant, id, alias_revision).await?;
            lineage::jump(&mut tx, tenant, id, tree_revision, None, None).await?;
            lineage::jump(&mut tx, tenant, id, alias_revision, Some(revision), None).await?;
            out.revision = Some(tree_revision);
            out.downloaded = rows.len();
        }
        let tree_revision = out.revision.expect("a delta fetch recorded its tree");
        if !plan.has_row {
            insert_upstream_tx(&mut tx, tenant, id, plan.commit, plan.origin, tree_revision)
                .await?;
            state::set_commit_label_tx(
                &mut tx,
                tenant,
                id,
                tree_revision,
                plan.origin.branch,
                "fetch",
                &plan.commit.sha,
            )
            .await?;
        }
        import_check::record_exact_tx(
            &mut tx,
            tenant,
            id,
            tree_revision,
            &plan.commit.sha,
            plan.origin.repo,
        )
        .await?;
    } else {
        let mut fetched_tree: Option<RowTree> = None;
        if let Some(stream) = fetched_stream {
            let (tree, skipped) = tree_rows::store_stream_tx(&mut tx, tenant, stream).await?;
            out.downloaded = tree.len();
            out.skipped = skipped;
            fetched_tree = Some(tree);
        }
        let wanted = if plan.checkout {
            match (fetched_tree.as_ref(), plan.stored) {
                (Some(tree), _) => Some(tree.clone()),
                (None, Some(stored)) => Some(
                    tree_rows::load_rows(&mut tx, tenant, id, TreeSource::Revision(stored)).await?,
                ),
                (None, None) => None,
            }
        } else if let Some(head) = plan.checkout_head {
            Some(tree_rows::load_rows(&mut tx, tenant, id, TreeSource::Revision(head)).await?)
        } else {
            None
        };
        if let Some(wanted) = wanted {
            if working_is_dirty(&mut tx, tenant, id, plan.current_tip).await? {
                return Err(workspace_git_dirty(
                    id,
                    "fetching into the checked-out branch",
                ));
            }
            let working = tree_rows::load_rows(&mut tx, tenant, id, TreeSource::Working).await?;
            let change = tree_rows::tree_change(&working, &wanted);
            if !change.is_empty() {
                (revision, _) =
                    tree_rows::materialize_tx(&mut tx, tenant, id, &wanted, "import", None).await?;
            }
            let commit = if plan.checkout {
                Some(plan.commit.sha.as_str())
            } else {
                plan.target.and_then(|branch| branch.head_commit.as_deref())
            };
            if plan.switch && !change.is_empty() {
                // The files of the branch that was left are gone.
                let follows = if plan.checkout {
                    plan.stored
                } else {
                    plan.checkout_head
                };
                lineage::jump(&mut tx, tenant, id, revision, follows, commit).await?;
            } else if let Some(commit) = commit {
                lineage::took_in(&mut tx, tenant, id, revision, commit).await?;
            }
            out.checked_out = Some(change);
            if plan.checkout && out.revision.is_none() {
                out.revision = Some(revision);
            }
        } else if let Some(tree) = &fetched_tree {
            let tree_revision = tree_rows::snapshot_tx(&mut tx, tenant, id, tree, None).await?;
            out.revision = Some(tree_revision);
        }
        if store
            && !plan.has_row
            && let Some(stored) = out.revision
        {
            insert_upstream_tx(&mut tx, tenant, id, plan.commit, plan.origin, stored).await?;
            state::set_commit_label_tx(
                &mut tx,
                tenant,
                id,
                stored,
                plan.origin.branch,
                "fetch",
                &plan.commit.sha,
            )
            .await?;
        }
    }
    record_facts(&mut tx, tenant, id, plan.facts).await?;
    remote_heads::apply_heads_tx(&mut tx, tenant, id, &heads).await?;
    if plan.relation.moves_branch() {
        move_branch_tx(
            &mut tx,
            tenant,
            id,
            plan.target,
            plan.origin,
            &plan.commit.sha,
        )
        .await?;
    }
    if plan.checkout {
        if let Some((base_commit, added, removed)) = &base_entry_delta {
            state::advance_base_delta_tx(
                &mut tx,
                tenant,
                id,
                plan.origin.repo,
                plan.origin.git_ref,
                base_commit,
                &plan.commit.sha,
                added,
                removed,
            )
            .await?;
        } else {
            state::advance_base_tx(
                &mut tx,
                tenant,
                id,
                plan.origin.repo,
                plan.origin.git_ref,
                &plan.commit.sha,
            )
            .await?;
        }
    }
    if plan.switch {
        sqlx::query(
            "UPDATE workspace_git_state SET current_branch = $3, updated_at = now() \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid",
        )
        .bind(tenant)
        .bind(id)
        .bind(plan.origin.branch)
        .execute(&mut *tx)
        .await?;
    }
    let (final_revision, files, bytes): (i64, i64, i64) = sqlx::query_as(
        r"
        SELECT w.revision,
               COALESCE((SELECT count(*) FROM workspace_files f
                         WHERE f.tenant_id = $1 AND f.workspace_id = w.id), 0)::bigint,
               COALESCE((SELECT sum(f.size) FROM workspace_files f
                         WHERE f.tenant_id = $1 AND f.workspace_id = w.id), 0)::bigint
        FROM workspaces w
        WHERE w.tenant_id = $1 AND w.id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    out.final_revision = final_revision;
    out.files = files;
    out.bytes = bytes;
    tx.commit().await?;
    Ok(out)
}

/// The response's `status` value when the post-commit read fails: built from what the fetch
/// already knows, so an applied fetch is still reported.
fn fallback_status(
    meta: &WorkspaceMeta,
    current_branch: &str,
    branch_name: &str,
    plan: &Plan<'_>,
    recorded: &Recorded,
) -> Value {
    let head = plan
        .target
        .and_then(|branch| branch.head_commit.clone())
        .or_else(|| {
            plan.relation
                .moves_branch()
                .then_some(plan.commit.sha.clone())
        });
    json!({
        "workspace_id": meta.id,
        "revision": recorded.final_revision,
        "import_check": Value::Null,
        "current_branch": if plan.switch { branch_name } else { current_branch },
        "branch": { "name": branch_name, "head_commit": head, "dirty": false },
        "branches": [],
        "head": Value::Null,
        "base": Value::Null,
        "dirty": false,
        "working_tree": {
            "added": [],
            "modified": [],
            "removed": [],
            "files_changed": 0,
            "truncated": false,
        },
        "pushed": false,
        "operation": Value::Null,
        "commits": [],
    })
}

/// Fetch a GitHub ref into a workspace branch.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), `source_repo_not_allowed` (400),
/// `workspace_git_not_configured` (503), `workspace_git_not_found`/`workspace_git_unavailable`,
/// `operation_in_progress` (409), `workspace_git_dirty` (409) when the fetch would replace
/// uncommitted changes, `branch_moved` (409, retryable), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: resolve, relate, decide and report in one flow.
pub async fn fetch(
    pool: &sqlx::PgPool,
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    tenant: &str,
    req: &GitFetchRequest,
) -> Result<Value, AppError> {
    validate_repo(&req.repo)?;
    validate_ref_name(&req.git_ref)?;
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    workspace_store::ensure_ready(pool, tenant, &req.workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    // Read the current branch without creating state: the recording transaction creates the
    // default state, so a failed fetch leaves no branch row behind.
    let stored_branch = current_branch_or_default(pool, tenant, &meta.id).await?;
    let state_existed = stored_branch.is_some();
    let current_branch = stored_branch.unwrap_or_else(|| DEFAULT_BRANCH.to_owned());
    let branch_name = req.branch.clone().unwrap_or_else(|| current_branch.clone());
    validate_branch_name(&branch_name)?;
    ensure_no_operation(pool, tenant, &meta.id).await?;

    let upstream = UpstreamRepo::open(github_app, allowlist, &req.repo, &req.git_ref).await?;
    let fetched = upstream.resolve(&req.git_ref).await?;
    let commits = load_commits(pool, tenant, &meta.id).await?;
    let mut history = History::load(pool, tenant, &meta.id, &commits).await?;
    for parent in &fetched.parents {
        history.link(&fetched.sha, parent);
    }
    let creation = creation_base(&meta);
    let is_current = branch_name == current_branch;
    let target = match get_branch(pool, tenant, &meta.id, &branch_name).await? {
        Some(row) => Some(row),
        None if !state_existed && branch_name == DEFAULT_BRANCH => {
            Some(default_branch_row(&meta, &branch_name))
        }
        None => None,
    };
    let current_row = if is_current {
        None
    } else {
        match get_branch(pool, tenant, &meta.id, &current_branch).await? {
            Some(row) => Some(row),
            None if !state_existed && current_branch == DEFAULT_BRANCH => {
                Some(default_branch_row(&meta, &current_branch))
            }
            None => None,
        }
    };
    let target_tip = branch_tip(target.as_ref(), creation, &commits)?;
    let current_tip = if is_current {
        target_tip.clone()
    } else {
        branch_tip(current_row.as_ref(), creation, &commits)?
    };
    let tips: BTreeSet<String> = [&target_tip, &current_tip]
        .into_iter()
        .flatten()
        .map(|tip| tip.commit.clone())
        .collect();
    let mut facts = connect(&upstream, &commits, &mut history, &tips, &fetched.sha, true).await?;
    // The other branches may merge this commit later, when no GitHub call is made.
    let mut other_tips: BTreeSet<String> = BTreeSet::new();
    for branch in state::list_branches(pool, tenant, &meta.id).await? {
        if let Some(tip) = branch_tip(Some(&branch), creation, &commits)?
            && !tips.contains(&tip.commit)
        {
            other_tips.insert(tip.commit);
        }
    }
    facts.append(
        &mut connect(
            &upstream,
            &commits,
            &mut history,
            &other_tips,
            &fetched.sha,
            false,
        )
        .await?,
    );
    let relation = relate(
        &history,
        target_tip.as_ref(),
        &fetched.sha,
        is_current && meta.files > 0,
    );

    let adopts = is_current || req.switch;
    // The files of the creation base are already checked out on a branch that never committed.
    let same_files = is_current
        && target_tip
            .as_ref()
            .is_some_and(|tip| tip.unborn && tip.commit == fetched.sha);
    let checkout = adopts && relation.moves_branch() && !same_files;
    let checkout_head = target_tip
        .as_ref()
        .filter(|_| req.switch && !is_current && relation == Relation::UpToDate)
        .map(|tip| tip.revision);
    let switched = req.switch && relation != Relation::Diverged;
    if checkout || checkout_head.is_some() {
        let mut conn = pool.acquire().await?;
        if working_is_dirty(&mut conn, tenant, &meta.id, current_tip.as_ref()).await? {
            return Err(workspace_git_dirty(
                &meta.id,
                "fetching into the checked-out branch",
            ));
        }
    }

    let origin = Origin {
        repo: &req.repo,
        git_ref: &req.git_ref,
        branch: &branch_name,
    };
    // Before anything is stored: GitHub not answering then fails a fetch that changed nothing.
    let head_branches = remote_heads::branches_of(&upstream, &req.git_ref, &fetched.sha).await?;
    let heads = remote_heads::plan_import(
        pool,
        tenant,
        &meta.id,
        &upstream,
        &head_branches,
        &fetched.sha,
    )
    .await?;

    // Merge-base trees of a diverged branch, opened before the transaction that records them.
    let mut merge_bases = Vec::new();
    if relation != Relation::UpToDate {
        let mut stored_bases: BTreeSet<String> = BTreeSet::new();
        for tip in &tips {
            let Some(base) = history.merge_base(tip, &fetched.sha) else {
                continue;
            };
            if base == *tip
                || base == fetched.sha
                || creation == Some(base.as_str())
                || commits.contains_key(&base)
                || !stored_bases.insert(base.clone())
            {
                continue;
            }
            let commit = upstream.resolve(&base).await?;
            let stream = upstream.tree_stream(&commit.sha).await?;
            merge_bases.push((commit, stream));
        }
    }
    let row = commits.get(&fetched.sha);
    let stored = row
        .map(|row| row.revision)
        .or_else(|| (creation == Some(fetched.sha.as_str())).then_some(0));
    let mut delta = None;
    let mut fetched_stream = None;
    if relation != Relation::UpToDate && stored.is_none() {
        let single_root =
            meta.roots.len() <= 1 && meta.roots.iter().all(|root| root.root.is_empty());
        let delta_host = !checkout || is_current;
        if relation == Relation::FastForward
            && delta_host
            && single_root
            && let Some(tip) = target_tip.as_ref()
            && base_is_exact(pool, tenant, &meta.id, tip.revision, &tip.commit).await?
        {
            delta = try_delta(
                pool,
                tenant,
                &meta.id,
                &upstream,
                &tip.commit,
                tip.revision,
                &fetched.sha,
            )
            .await?;
        }
        if delta.is_none() {
            fetched_stream = Some(upstream.tree_stream(&fetched.sha).await?);
        }
    }
    let plan = Plan {
        meta: &meta,
        current_branch: &current_branch,
        commit: &fetched,
        origin,
        relation,
        stored,
        has_row: row.is_some(),
        facts: &facts,
        target: target.as_ref(),
        current_tip: current_tip.as_ref(),
        checkout,
        checkout_head,
        switch: switched && !is_current,
    };
    let prepared = Prepared {
        fetched_stream,
        merge_bases,
        delta,
        heads,
    };
    let recorded = record(pool, tenant, &plan, prepared, req.expected_revision).await?;

    // Everything after the commit is best effort: an applied fetch must not become an error
    // because a follow-up read failed.
    let imported = match import_check::after_import(pool, tenant, &meta.id, &upstream).await {
        Ok(check) => check,
        Err(error) => {
            tracing::warn!(%error, workspace_id = %meta.id, "the fetch import check could not be recorded");
            match import_check::status(pool, tenant, &meta.id).await {
                Ok(check) => check,
                Err(error) => {
                    tracing::warn!(%error, workspace_id = %meta.id, "the fetch import check could not be read");
                    None
                }
            }
        }
    };
    let status_value = match state::status_value(pool, tenant, &meta.id, &branch_name).await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, workspace_id = %meta.id, "the fetch status could not be read");
            fallback_status(&meta, &current_branch, &branch_name, &plan, &recorded)
        }
    };
    let checked_out = recorded.checked_out.is_some();
    let revision = if checked_out {
        recorded.final_revision
    } else {
        recorded.revision.unwrap_or(recorded.final_revision)
    };
    let change = recorded.checked_out.unwrap_or(TreeChange {
        added: recorded.downloaded,
        ..TreeChange::default()
    });
    let diverged = relation == Relation::Diverged;
    Ok(json!({
        "workspace_id": meta.id,
        "repo": req.repo,
        "ref": req.git_ref,
        "fetched_commit": fetched.sha,
        "branch": branch_name,
        "relation": relation.as_str(),
        "head_updated": relation.moves_branch(),
        "merge_required": diverged,
        "hint": diverged.then(|| format!(
            "branch {branch_name:?} and {}@{} both have commits the other lacks, so the branch \
             was not moved; merge (POST /api/git/merge, from {}) or rebase onto that commit",
            req.repo, req.git_ref, fetched.sha
        )),
        "switched": switched,
        "revision": revision,
        "workspace_revision": recorded.final_revision,
        "imported": change.added,
        "replaced": change.modified,
        "removed": change.removed,
        "existing_skipped": 0,
        "files": recorded.files,
        "bytes": recorded.bytes,
        "skipped": recorded.skipped,
        "import_check": imported,
        "status": status_value,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tip(commit: &str) -> Tip {
        Tip {
            commit: commit.to_owned(),
            revision: 1,
            unborn: false,
        }
    }

    fn unborn(commit: &str) -> Tip {
        Tip {
            commit: commit.to_owned(),
            revision: 0,
            unborn: true,
        }
    }

    #[test]
    fn a_branch_only_moves_forward() {
        let mut history = History::default();
        history.link("local", "base");
        history.link("remote", "base");
        assert_eq!(
            relate(&history, Some(&tip("base")), "remote", false),
            Relation::FastForward
        );
        assert_eq!(
            relate(&history, Some(&tip("local")), "remote", false),
            Relation::Diverged
        );
        assert_eq!(
            relate(&history, Some(&tip("remote")), "base", false),
            Relation::UpToDate
        );
        assert_eq!(relate(&history, None, "remote", false), Relation::Created);
        assert_eq!(relate(&history, None, "remote", true), Relation::Diverged);
    }

    #[test]
    fn an_unborn_branch_on_the_fetched_commit_is_up_to_date() {
        let history = History::default();
        assert_eq!(
            relate(&history, Some(&unborn("base")), "base", true),
            Relation::UpToDate
        );
    }

    #[test]
    fn only_the_newest_commit_of_a_line_is_compared() {
        let mut history = History::default();
        history.link("c", "b");
        history.link("b", "a");
        let ids = BTreeSet::from(["a", "b", "c", "x"].map(str::to_owned));
        assert_eq!(
            newest(&history, &ids),
            BTreeSet::from(["c", "x"].map(str::to_owned))
        );
    }
}
