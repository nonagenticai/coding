//! Delivering onto a branch that already exists.
//!
//! The branch may hold commits this workspace has never seen: a claim marker, another session's
//! work, a merge of the base. A delivery therefore puts its commit on top of the branch head and
//! applies only what the workspace changed since the two last agreed. A path that both sides
//! changed is refused, and the ref only ever moves forward.

use std::collections::{BTreeMap, BTreeSet};

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::domain::{JobError, OutputSpec};
use crate::workspace::PathFilter;
use crate::workspace_git::{remote_heads, state};

use super::{
    DeliveryContext, Github, deliver_app_error, ensure_time, github, github_failed, invalid,
};

/// Most paths named in one error or result.
const MAX_LISTED_PATHS: usize = 100;

/// One leaf of a git tree.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub(super) sha: String,
    pub(super) mode: String,
    pub(super) kind: String,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.sha == other.sha && self.mode == other.mode
    }
}

/// A git tree's leaves by path.
pub(super) type Entries = BTreeMap<String, Entry>;

/// A commit with the tree and parents a delivery needs.
#[derive(Debug, Clone)]
pub(super) struct Commit {
    pub(super) sha: String,
    pub(super) tree: String,
    pub(super) parents: Vec<String>,
}

/// The workspace as the branch last received it.
#[derive(Debug, Default)]
pub(super) struct Reference {
    /// What the branch received, completed with the base for paths a filter left out.
    pub(super) entries: Entries,
    /// The paths the workspace itself held.
    pub(super) held: BTreeSet<String>,
}

/// What one delivery changes on its target tree.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    /// Delivered files to write.
    pub(super) write: BTreeSet<String>,
    /// Paths to delete from the target.
    pub(super) delete: BTreeSet<String>,
    /// Paths changed both in the workspace and on the target; also in `write` or `delete`.
    pub(super) conflicts: Vec<String>,
    /// Paths only the target changed: its version stays.
    pub(super) kept: Vec<String>,
}

impl Plan {
    pub(super) fn is_empty(&self) -> bool {
        self.write.is_empty() && self.delete.is_empty()
    }
}

/// Three-way comparison of the delivered files with `target`. `known` is the state both sides
/// started from; without one every file that replaces another version is a conflict.
pub(super) fn plan(
    delivered: &Entries,
    absent: &BTreeSet<String>,
    known: Option<&Entries>,
    target: &Entries,
) -> Plan {
    let mut plan = Plan::default();
    for (path, file) in delivered {
        let current = target.get(path);
        if current == Some(file) {
            continue;
        }
        if let Some(known) = known {
            let before = known.get(path);
            if before == Some(file) {
                plan.kept.push(path.clone());
                continue;
            }
            if before != current {
                plan.conflicts.push(path.clone());
            }
        } else if current.is_some() {
            plan.conflicts.push(path.clone());
        }
        plan.write.insert(path.clone());
    }
    for path in absent {
        let Some(current) = target.get(path) else {
            continue;
        };
        if let Some(known) = known {
            let Some(before) = known.get(path) else {
                plan.kept.push(path.clone());
                continue;
            };
            if before != current {
                plan.conflicts.push(path.clone());
            }
        }
        plan.delete.insert(path.clone());
    }
    plan
}

/// Paths the workspace changed since its `recorded` base that also changed between that base and
/// the current `tip`.
pub(super) fn moved_base_conflicts(
    delivered: &Entries,
    absent: &BTreeSet<String>,
    recorded: &Entries,
    tip: &Entries,
) -> BTreeSet<String> {
    let upstream_changed = |path: &str| recorded.get(path) != tip.get(path);
    let written = delivered
        .iter()
        .filter(|(path, file)| {
            recorded.get(*path) != Some(*file)
                && tip.get(*path) != Some(*file)
                && upstream_changed(path)
        })
        .map(|(path, _)| path);
    let deleted = absent
        .iter()
        .filter(|path| tip.contains_key(*path) && upstream_changed(path));
    written.chain(deleted).cloned().collect()
}

/// At most [`MAX_LISTED_PATHS`] of `paths`.
pub(super) fn listed(paths: &[String]) -> &[String] {
    &paths[..paths.len().min(MAX_LISTED_PATHS)]
}

async fn get(context: &DeliveryContext<'_>, path: &str) -> Result<Github, JobError> {
    ensure_time(context.deadline)?;
    github(
        context.client,
        context.api,
        context.token,
        Method::GET,
        path,
        None,
    )
    .await
}

/// Read one commit.
pub(super) async fn commit(
    context: &DeliveryContext<'_>,
    repo: &str,
    sha: &str,
) -> Result<Commit, JobError> {
    let path = format!("/repos/{repo}/git/commits/{sha}");
    let response = get(context, &path).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    let tree = response.body["tree"]["sha"]
        .as_str()
        .ok_or_else(|| invalid(format!("commit {sha} has no tree")))?
        .to_owned();
    let parents = response.body["parents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|parent| parent["sha"].as_str().map(str::to_owned))
        .collect();
    Ok(Commit {
        sha: sha.to_owned(),
        tree,
        parents,
    })
}

/// List every leaf of a tree; a listing GitHub truncated is refused.
pub(super) async fn tree_entries(
    context: &DeliveryContext<'_>,
    repo: &str,
    tree: &str,
) -> Result<Entries, JobError> {
    let path = format!("/repos/{repo}/git/trees/{tree}?recursive=1");
    let response = get(context, &path).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    if response.body["truncated"].as_bool().unwrap_or(false) {
        return Err(JobError {
            code: "output_base_tree_truncated".to_owned(),
            message: "GitHub truncated the base tree listing; refusing to guess deletions"
                .to_owned(),
            details: None,
            retryable: false,
        });
    }
    let mut entries = Entries::new();
    for item in response.body["tree"].as_array().into_iter().flatten() {
        let (Some(path), Some(sha)) = (item["path"].as_str(), item["sha"].as_str()) else {
            continue;
        };
        let kind = item["type"].as_str().unwrap_or("blob");
        if kind == "blob" || kind == "commit" {
            entries.insert(
                path.to_owned(),
                Entry {
                    sha: sha.to_owned(),
                    mode: item["mode"].as_str().unwrap_or("100644").to_owned(),
                    kind: kind.to_owned(),
                },
            );
        }
    }
    Ok(entries)
}

async fn head_sha(
    context: &DeliveryContext<'_>,
    repo: &str,
    branch: &str,
) -> Result<Option<String>, JobError> {
    let path = format!("/repos/{repo}/git/ref/heads/{branch}");
    let response = get(context, &path).await?;
    if response.status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    response.body["object"]["sha"]
        .as_str()
        .map(|sha| Some(sha.to_owned()))
        .ok_or_else(|| invalid(format!("the ref {branch} has no commit")))
}

/// The head of the delivery branch, or `None` when the branch does not exist.
pub(super) async fn head(
    context: &DeliveryContext<'_>,
    repo: &str,
    branch: &str,
) -> Result<Option<Commit>, JobError> {
    match head_sha(context, repo, branch).await? {
        Some(sha) => Ok(Some(commit(context, repo, &sha).await?)),
        None => Ok(None),
    }
}

/// Compare the head with `output.expected_head`. Returns true when the branch is one commit past
/// it: only a repeat of a delivery that already landed may continue then.
pub(super) fn check_expected_head(
    output: &OutputSpec,
    branch: &str,
    head: Option<&Commit>,
) -> Result<bool, JobError> {
    let Some(expected) = output.expected_head.as_deref() else {
        return Ok(false);
    };
    match head {
        Some(head) if head.sha == expected => Ok(false),
        Some(head) if head.parents == [expected] => Ok(true),
        _ => Err(moved(
            &output.repo,
            branch,
            Some(expected),
            head.map(|head| head.sha.as_str()),
        )),
    }
}

/// The refusal for a branch that is not where this delivery needs it.
pub(super) fn moved(
    repo: &str,
    branch: &str,
    expected: Option<&str>,
    actual: Option<&str>,
) -> JobError {
    JobError {
        code: "output_branch_moved".to_owned(),
        message: format!(
            "branch {branch} of {repo} is at {}, not at {}; nothing was changed on it. Check the \
             new commits and deliver again",
            actual.unwrap_or("no commit"),
            expected.unwrap_or("no commit"),
        ),
        details: Some(json!({
            "repo": repo,
            "branch": branch,
            "expected_head": expected,
            "actual_head": actual,
        })),
        retryable: false,
    }
}

/// The refusal for paths that the workspace and the branch both changed.
pub(super) fn conflict(repo: &str, branch: &str, head: &str, paths: &[String]) -> JobError {
    JobError {
        code: "output_branch_conflict".to_owned(),
        message: format!(
            "{} path(s) changed both in the workspace and on branch {branch} of {repo}; nothing \
             was written. Fetch the branch into the workspace, merge it (do not rebase: that drops \
             the branch's own commits) and deliver again, or set \
             expected_head to {head} to put the workspace's version on top",
            paths.len()
        ),
        details: Some(json!({
            "repo": repo,
            "branch": branch,
            "branch_head": head,
            "conflict_paths": listed(paths),
            "conflict_count": paths.len(),
        })),
        retryable: false,
    }
}

/// What the workspace looked like when the branch last received it: the workspace commit the
/// branch head is, or this workspace's last delivery that the head still contains.
pub(super) async fn reference(
    context: &DeliveryContext<'_>,
    output: &OutputSpec,
    branch: &str,
    head: &str,
    base: &Entries,
) -> Result<Option<Reference>, JobError> {
    let Some(workspace_id) = context.workspace_id else {
        return Ok(None);
    };
    let tenant = &context.claim.tenant_id;
    let root = output.root.as_deref().unwrap_or("");
    let Some(descent) = context.descent else {
        return Ok(None);
    };
    if root.is_empty()
        && let Some(revision) =
            state::merged_revision(context.pool, tenant, workspace_id, head, descent)
                .await
                .map_err(deliver_app_error)?
        && let Some(carried) = revision_entries(context, workspace_id, revision, root).await?
    {
        return Ok(Some(Reference {
            held: carried.keys().cloned().collect(),
            entries: carried,
        }));
    }
    let last: Option<(String, i64, Vec<String>, Vec<String>)> = sqlx::query_as(
        "SELECT commit, revision, include, exclude FROM workspace_deliveries \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND branch = $4 \
           AND root = $5",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(&output.repo)
    .bind(branch)
    .bind(root)
    .fetch_optional(context.pool)
    .await
    .map_err(|error| deliver_app_error(error.into()))?;
    let Some((commit, revision, include, exclude)) = last else {
        return Ok(None);
    };
    if !descent.holds_revision(revision) {
        // The files were restored or checked out from before that delivery, so they say nothing
        // about what it published.
        return Ok(None);
    }
    if !contains(context, &output.repo, head, &commit).await? {
        // The branch was deleted or rewritten since: what was delivered is not on it any more.
        return Ok(None);
    }
    let filter = PathFilter::for_delivery(&include, &exclude)
        .map_err(|error| invalid(format!("recorded delivery filter: {error}")))?;
    let Some(mut carried) = revision_entries(context, workspace_id, revision, root).await? else {
        return Ok(None);
    };
    carried.retain(|path, _| filter.matches(path));
    let mut entries: Entries = base
        .iter()
        .filter(|(path, _)| !filter.matches(path))
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect();
    let paths = carried.keys().cloned().collect();
    entries.append(&mut carried);
    Ok(Some(Reference {
        entries,
        held: paths,
    }))
}

/// Refuse a branch that no longer contains the head this workspace last saw on it: somebody
/// removed commits, and the workspace still has their changes. `head` is `None` when the branch is
/// gone; that is fine once its commits are on the base, from which it would be created again. With
/// `pinned` the caller chose the head, and nothing is refused. Returns the last seen head when it is
/// still part of the branch.
pub(super) async fn refuse_rewound(
    context: &DeliveryContext<'_>,
    repo: &str,
    branch: &str,
    head: Option<&str>,
    base: &str,
    pinned: bool,
) -> Result<Option<String>, JobError> {
    let Some(workspace_id) = context.workspace_id else {
        return Ok(None);
    };
    let tenant = &context.claim.tenant_id;
    let seen = remote_heads::last_seen(context.pool, tenant, workspace_id, repo, branch)
        .await
        .map_err(deliver_app_error)?;
    let Some(seen) = seen else {
        return Ok(None);
    };
    if contains(context, repo, head.unwrap_or(base), &seen).await? {
        return Ok(Some(seen));
    }
    if pinned {
        return Ok(None);
    }
    let (what, way_out) = match head {
        Some(head) => (
            format!("no longer contains {seen}, the head this workspace last saw there"),
            format!("set expected_head to {head} to deliver on top of the branch as it is"),
        ),
        None => (
            format!("was deleted after this workspace last saw it at {seen}"),
            "create the branch again at the commit it should start from (github_call \
             branches_create) and set expected_head to that commit"
                .to_owned(),
        ),
    };
    Err(JobError {
        code: "output_branch_rewound".to_owned(),
        message: format!(
            "branch {branch} of {repo} {what}: commits were removed, and this delivery could bring \
             their changes back. Nothing was written. Check why, take the removed changes out of \
             the workspace, and {way_out}"
        ),
        details: Some(json!({
            "repo": repo,
            "branch": branch,
            "last_seen_head": seen,
            "branch_head": head,
        })),
        retryable: false,
    })
}

/// Whether `ancestor` is part of the history of `head`.
pub(super) async fn contains(
    context: &DeliveryContext<'_>,
    repo: &str,
    head: &str,
    ancestor: &str,
) -> Result<bool, JobError> {
    if head == ancestor {
        return Ok(true);
    }
    let path = format!("/repos/{repo}/compare/{ancestor}...{head}?per_page=1");
    let response = get(context, &path).await?;
    if response.status == StatusCode::NOT_FOUND {
        return Ok(false);
    }
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    Ok(response.body["merge_base_commit"]["sha"] == ancestor)
}

/// The files of one workspace revision below `root`, as git tree leaves.
async fn revision_entries(
    context: &DeliveryContext<'_>,
    workspace_id: &str,
    revision: i64,
    root: &str,
) -> Result<Option<Entries>, JobError> {
    let known = state::revision_exists(
        context.pool,
        &context.claim.tenant_id,
        workspace_id,
        revision,
    )
    .await
    .map_err(deliver_app_error)?;
    if !known {
        return Ok(None);
    }
    let rows: Vec<(String, i32, String)> = sqlx::query_as(
        "SELECT f.path, f.mode, COALESCE(b.git_sha1, coding_git_blob_sha1(b.bytes)) \
         FROM workspace_revision_files f \
         JOIN workspace_blobs b ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256 \
         WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision = $3",
    )
    .bind(&context.claim.tenant_id)
    .bind(workspace_id)
    .bind(revision)
    .fetch_all(context.pool)
    .await
    .map_err(|error| deliver_app_error(error.into()))?;
    let prefix = if root.is_empty() {
        String::new()
    } else {
        format!("{root}/")
    };
    Ok(Some(
        rows.into_iter()
            .filter_map(|(path, mode, sha)| {
                let mode = match mode {
                    0o120_000 => "120000",
                    mode if mode & 0o111 != 0 => "100755",
                    _ => "100644",
                };
                let path = path.strip_prefix(&prefix)?.to_owned();
                Some((
                    path,
                    Entry {
                        sha,
                        mode: mode.to_owned(),
                        kind: "blob".to_owned(),
                    },
                ))
            })
            .collect(),
    ))
}

/// Create the branch at `commit`, or move it forward from `head`. Never a forced update: a
/// branch that moved in the meantime is refused.
pub(super) async fn publish(
    context: &DeliveryContext<'_>,
    repo: &str,
    branch: &str,
    head: Option<&Commit>,
    commit: &str,
) -> Result<(), JobError> {
    let (method, path, body) = match head {
        None => (
            Method::POST,
            format!("/repos/{repo}/git/refs"),
            json!({"ref": format!("refs/heads/{branch}"), "sha": commit}),
        ),
        Some(_) => (
            Method::PATCH,
            format!("/repos/{repo}/git/refs/heads/{branch}"),
            json!({"sha": commit, "force": false}),
        ),
    };
    ensure_time(context.deadline)?;
    let response = github(
        context.client,
        context.api,
        context.token,
        method,
        &path,
        Some(&body),
    )
    .await?;
    if response.status.is_success() {
        return Ok(());
    }
    if response.status != StatusCode::UNPROCESSABLE_ENTITY {
        return Err(github_failed(response.status, &response.body, &path));
    }
    let expected = head.map(|head| head.sha.as_str());
    let actual = head_sha(context, repo, branch).await?;
    if actual.as_deref() == Some(commit) {
        // An earlier try of this same request landed and its answer was lost.
        return Ok(());
    }
    if actual.as_deref() == expected {
        return Err(github_failed(response.status, &response.body, &path));
    }
    Err(moved(repo, branch, expected, actual.as_deref()))
}

/// The refusal for an existing branch whose files nothing on record explains.
pub(super) fn unrecorded(repo: &str, branch: &str, head: &str, paths: &[String]) -> JobError {
    JobError {
        code: "output_branch_conflict".to_owned(),
        message: format!(
            "{} path(s) of this delivery differ on branch {branch} of {repo}, which is at {head} \
             and not at a commit this service delivered last, so somebody else may have changed \
             them; nothing was written. Either read the branch and set expected_head to {head} to \
             put this version on top, or deliver from a workspace source that has fetched and \
             merged the branch",
            paths.len()
        ),
        details: Some(json!({
            "repo": repo,
            "branch": branch,
            "branch_head": head,
            "conflict_paths": listed(paths),
            "conflict_count": paths.len(),
        })),
        retryable: false,
    }
}

/// Whether `head` is the commit this tenant last delivered to the branch. The new commit gets
/// `head` as its parent and the ref only moves forward, so a commit that lands after this check
/// makes the delivery fail and is never lost.
pub(super) async fn is_own_head(
    context: &DeliveryContext<'_>,
    repo: &str,
    branch: &str,
    head: &str,
) -> Result<bool, JobError> {
    let last: Option<String> = sqlx::query_scalar(
        "SELECT commit_id FROM delivered_branch_heads \
         WHERE tenant_id = $1 AND repo = $2 AND branch = $3",
    )
    .bind(&context.claim.tenant_id)
    .bind(repo.to_ascii_lowercase())
    .bind(branch)
    .fetch_optional(context.pool)
    .await
    .map_err(|error| deliver_app_error(error.into()))?;
    Ok(last.as_deref() == Some(head))
}

/// Remember which commit, and for a workspace which revision, the branch now carries. The commits
/// `below` are part of its history.
pub(super) async fn record(
    context: &DeliveryContext<'_>,
    output: &OutputSpec,
    branch: &str,
    commit: &str,
    below: &[&str],
) -> Result<(), JobError> {
    sqlx::query(
        "INSERT INTO delivered_branch_heads (tenant_id, repo, branch, commit_id) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, repo, branch) DO UPDATE \
           SET commit_id = EXCLUDED.commit_id, updated_at = now()",
    )
    .bind(&context.claim.tenant_id)
    .bind(output.repo.to_ascii_lowercase())
    .bind(branch)
    .bind(commit)
    .execute(context.pool)
    .await
    .map_err(|error| deliver_app_error(error.into()))?;
    let (Some(workspace_id), Some(revision)) = (context.workspace_id, context.workspace_revision)
    else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO workspace_deliveries \
           (tenant_id, workspace_id, repo, branch, root, commit, revision, include, exclude) \
         VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (workspace_id, repo, branch, root) DO UPDATE SET \
           commit = EXCLUDED.commit, revision = EXCLUDED.revision, \
           include = EXCLUDED.include, exclude = EXCLUDED.exclude, updated_at = now()",
    )
    .bind(&context.claim.tenant_id)
    .bind(workspace_id)
    .bind(&output.repo)
    .bind(branch)
    .bind(output.root.as_deref().unwrap_or(""))
    .bind(commit)
    .bind(revision)
    .bind(&output.include)
    .bind(&output.exclude)
    .execute(context.pool)
    .await
    .map_err(|error| deliver_app_error(error.into()))?;
    let tenant = &context.claim.tenant_id;
    remote_heads::saw(
        context.pool,
        tenant,
        workspace_id,
        &output.repo,
        branch,
        commit,
        below,
    )
    .await
    .map_err(deliver_app_error)
}

/// Tree entries that delete `paths` from `target`.
pub(super) fn deletions(paths: &BTreeSet<String>, target: &Entries) -> Vec<Value> {
    paths
        .iter()
        .filter_map(|path| {
            let entry = target.get(path)?;
            Some(json!({
                "path": path,
                "mode": entry.mode,
                "type": entry.kind,
                "sha": Value::Null,
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{BTreeSet, Entries, Entry, moved_base_conflicts, plan};

    fn tree(files: &[(&str, &str)]) -> Entries {
        files
            .iter()
            .map(|(path, sha)| {
                (
                    (*path).to_owned(),
                    Entry {
                        sha: (*sha).to_owned(),
                        mode: "100644".to_owned(),
                        kind: "blob".to_owned(),
                    },
                )
            })
            .collect()
    }

    fn set(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn only_the_workspace_changes_are_applied() {
        let known = tree(&[("ours", "1"), ("theirs", "1"), ("both", "1"), ("same", "1")]);
        let files = tree(&[("ours", "2"), ("theirs", "1"), ("both", "2"), ("same", "1")]);
        let target = tree(&[("ours", "1"), ("theirs", "3"), ("both", "3"), ("same", "1")]);
        let plan = plan(&files, &BTreeSet::new(), Some(&known), &target);
        assert_eq!(plan.write, set(&["both", "ours"]));
        assert_eq!(plan.conflicts, ["both"]);
        assert_eq!(plan.kept, ["theirs"]);
    }

    #[test]
    fn a_change_that_already_landed_is_not_repeated() {
        let known = tree(&[("a", "1"), ("gone", "1")]);
        let files = tree(&[("a", "2")]);
        assert!(plan(&files, &set(&["gone"]), Some(&known), &files).is_empty());
    }

    #[test]
    fn deletions_respect_what_the_branch_changed() {
        let known = tree(&[("gone", "1"), ("edited", "1")]);
        let target = tree(&[("gone", "1"), ("edited", "2"), ("readded", "1")]);
        let absent = set(&["gone", "edited", "readded"]);
        let plan = plan(&Entries::new(), &absent, Some(&known), &target);
        assert_eq!(plan.delete, set(&["edited", "gone"]));
        assert_eq!(plan.conflicts, ["edited"]);
        assert_eq!(plan.kept, ["readded"]);
    }

    #[test]
    fn without_a_known_state_replacing_another_version_is_a_conflict() {
        let files = tree(&[("a", "2"), ("b", "1")]);
        let target = tree(&[("a", "1"), ("b", "1"), ("c", "1")]);
        let plan = plan(&files, &BTreeSet::new(), None, &target);
        assert_eq!(plan.write, set(&["a"]));
        assert_eq!(plan.conflicts, ["a"]);
        assert!(plan.delete.is_empty());
    }

    #[test]
    fn a_moved_base_conflicts_only_where_both_sides_changed() {
        let recorded = tree(&[("ours", "1"), ("theirs", "1"), ("both", "1"), ("gone", "1")]);
        let files = tree(&[("ours", "2"), ("theirs", "1"), ("both", "2")]);
        let tip = tree(&[("ours", "1"), ("theirs", "3"), ("both", "3"), ("gone", "3")]);
        assert_eq!(
            moved_base_conflicts(&files, &set(&["gone"]), &recorded, &tip),
            set(&["both", "gone"])
        );
    }
}
