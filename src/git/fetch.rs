//! Fetch a ref from an allowlisted GitHub source repository into a workspace branch.
//!
//! The fetched commit is recorded under its real SHA with its real parents, and GitHub's compare
//! API tells how it relates to the commits the workspace already builds on. A branch only moves
//! when that is a fast-forward. When the histories diverged the branch and the working tree stay
//! as they are and the fetched commit becomes a merge or rebase source, so a later push carries
//! the upstream commit as a true ancestor.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::source_archive::SkippedEntry;
use crate::workspace_git::{UpstreamCommit, UpstreamRepo, is_commit_sha};
use crate::workspace_store::{self, WorkspaceMeta};

use super::ancestry::History;
use super::state::{
    self, BranchRow, CommitRow, GitFetchRequest, GitStatusRequest, MAX_AUTHOR_BYTES,
    MAX_COMMIT_MESSAGE_BYTES, TreeSource, check_expected, clip_chars, commit_not_found,
    commit_parents, creation_base, ensure_no_operation, ensure_state, get_branch, load_commits,
    validate_branch_name, validate_ref_name, validate_repo, workspace_git_dirty,
};
use super::tree_rows::{self, RowTree, TreeChange};
use super::{import_check, lineage, remote_heads};

/// Most compare requests one fetch may send. A workspace needs one per upstream line it builds on.
const MAX_COMPARES: usize = 32;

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

fn relate(
    history: &History,
    tip: Option<&Tip>,
    fetched: &str,
    keeps_unrelated_files: bool,
) -> Relation {
    match tip {
        Some(tip) if tip.commit == fetched && tip.unborn => Relation::FastForward,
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

async fn insert_facts_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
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
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Store the merge base of a diverged branch when the workspace has no tree for it, so the merge
/// compares both sides with the commit they really share.
async fn store_merge_base(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    upstream: &UpstreamRepo,
    commit: &str,
    origin: Origin<'_>,
    expected: Option<i64>,
) -> Result<(), AppError> {
    let commit = upstream.resolve(commit).await?;
    let stream = upstream.tree_stream(&commit.sha).await?;
    let mut tx = pool.begin().await?;
    tree_rows::lock_blobs_tx(&mut tx).await?;
    let (tree, _skipped) = tree_rows::store_stream_tx(&mut tx, tenant, stream).await?;
    let revision = tree_rows::snapshot_tx(&mut tx, tenant, workspace_id, &tree, expected).await?;
    insert_upstream_tx(&mut tx, tenant, workspace_id, &commit, origin, revision).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn working_is_dirty(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    tip: Option<&Tip>,
) -> Result<bool, AppError> {
    let revision = tip.map_or(0, |tip| tip.revision);
    let head = tree_rows::load_revision(conn, tenant, workspace_id, revision).await?;
    let working = tree_rows::load_rows(conn, tenant, workspace_id, TreeSource::Working).await?;
    Ok(!tree_rows::tree_change(&head, &working).is_empty())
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

/// What the recording transaction of a fetch did.
struct Recorded {
    revision: Option<i64>,
    downloaded: usize,
    checked_out: Option<TreeChange>,
    skipped: Vec<SkippedEntry>,
}

/// Everything [`record`] needs that was decided before the download.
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
    upstream: &UpstreamRepo,
    plan: &Plan<'_>,
    expected: Option<i64>,
) -> Result<Recorded, AppError> {
    let id = plan.meta.id.as_str();
    let store = plan.relation != Relation::UpToDate;
    let stream = if store && plan.stored.is_none() {
        Some(upstream.tree_stream(&plan.commit.sha).await?)
    } else {
        None
    };
    let mut tx = pool.begin().await?;
    tree_rows::lock_blobs_tx(&mut tx).await?;
    let mut out = Recorded {
        revision: plan.stored,
        downloaded: 0,
        checked_out: None,
        skipped: Vec::new(),
    };
    let mut fetched_tree: Option<RowTree> = None;
    if let Some(stream) = stream {
        let (tree, skipped) = tree_rows::store_stream_tx(&mut tx, tenant, stream).await?;
        out.downloaded = tree.len();
        out.skipped = skipped;
        fetched_tree = Some(tree);
    }
    let mut revision =
        state::lock_checkout_tx(&mut tx, tenant, id, expected, plan.current_branch, None).await?;
    let wanted = if plan.checkout {
        match (fetched_tree.as_ref(), plan.stored) {
            (Some(tree), _) => Some(tree.clone()),
            (None, Some(stored)) => {
                Some(tree_rows::load_rows(&mut tx, tenant, id, TreeSource::Revision(stored)).await?)
            }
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
        out.revision = Some(tree_rows::snapshot_tx(&mut tx, tenant, id, tree, None).await?);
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
    insert_facts_tx(&mut tx, tenant, id, plan.facts).await?;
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
    tx.commit().await?;
    Ok(out)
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
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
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
    let target = get_branch(pool, tenant, &meta.id, &branch_name).await?;
    let target_tip = branch_tip(target.as_ref(), creation, &commits)?;
    let current_tip = if is_current {
        target_tip.clone()
    } else {
        let current = get_branch(pool, tenant, &meta.id, &current_branch).await?;
        branch_tip(current.as_ref(), creation, &commits)?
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
    let mut expected = req.expected_revision;
    let mut stored_bases: BTreeSet<String> = BTreeSet::new();
    if relation != Relation::UpToDate {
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
            store_merge_base(pool, tenant, &meta.id, &upstream, &base, origin, expected).await?;
            // The snapshot added two revisions; the caller's check still applies to the rest.
            expected = expected.map(|revision| revision + 2);
        }
    }
    let row = commits.get(&fetched.sha);
    let plan = Plan {
        meta: &meta,
        current_branch: &current_branch,
        commit: &fetched,
        origin,
        relation,
        stored: row
            .map(|row| row.revision)
            .or_else(|| (creation == Some(fetched.sha.as_str())).then_some(0)),
        has_row: row.is_some(),
        facts: &facts,
        target: target.as_ref(),
        current_tip: current_tip.as_ref(),
        checkout,
        checkout_head,
        switch: switched && !is_current,
    };
    let recorded = record(pool, tenant, &upstream, &plan, expected).await?;
    let imported = import_check::after_import(pool, tenant, &meta.id, &upstream).await?;
    // A branch that was rewound keeps its old record: the push has to notice.
    let remote = req.git_ref.trim_start_matches("refs/heads/");
    if !is_commit_sha(remote) {
        let seen = remote_heads::seen(pool, tenant, &meta.id, &req.repo, remote).await?;
        if seen.is_none_or(|seen| history.is_ancestor(&seen, &fetched.sha)) {
            remote_heads::saw(pool, tenant, &meta.id, &req.repo, remote, &fetched.sha).await?;
        }
    }

    let after = workspace_store::get(pool, tenant, &meta.id).await?;
    let status_value = state::status(
        pool,
        tenant,
        &GitStatusRequest {
            workspace_id: meta.id.clone(),
            branch: Some(branch_name.clone()),
        },
    )
    .await?;
    let checked_out = recorded.checked_out.is_some();
    let revision = if checked_out {
        after.revision
    } else {
        recorded.revision.unwrap_or(after.revision)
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
        "workspace_revision": after.revision,
        "imported": change.added,
        "replaced": change.modified,
        "removed": change.removed,
        "existing_skipped": 0,
        "files": after.files,
        "bytes": after.bytes,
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
