//! Explicit workspace push: write a committed workspace branch to an allowlisted GitHub output
//! repository.
//!
//! Push is only reachable through the dedicated explicit request, requires the repository to be
//! on the output allowlist (public and private repositories alike), refuses protected/default
//! branches and never forces a ref: a remote head that moved since the recorded base/push must be
//! part of the pushed history (`fetch.rs` records it under its real SHA, a merge makes it a
//! parent). Fetch is the only other workspace git action that touches GitHub.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::Method;
use serde_json::{Value, json};

use crate::allowlist::OUTPUT_REPOS_ENV;
use crate::dev_container::git_checkout::{self, GitTreeFile};
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::github_gateway::is_protected_branch;
use crate::workspace_git::UpstreamRepo;
use crate::workspace_store;

use super::ancestry::History;
use super::state::{
    self, CommitRow, GitPushRequest, TreeSource, branch_not_found, check_expected, ensure_state,
    get_branch, get_commit, validate_branch_name, validate_commit_message, validate_ref_name,
    validate_repo,
};
use super::{import_check, remote_heads};

/// Largest remote tree listing accepted while preparing a push.
const MAX_REMOTE_TREE_ENTRIES: usize = 50_000;
/// Largest number of blobs uploaded before refusing (also bounded by the workspace caps).
const MAX_PUSH_BLOBS: usize = crate::limits::MAX_ENTRIES;

fn encode_path(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// One non-directory entry of a remote base tree, keyed by path for delta comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BaseTreeEntry {
    mode: String,
    sha: String,
    kind: String,
}

/// One change sent against a base tree: a local file to write or a base entry to delete.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeDelta<'a> {
    Write {
        path: &'a str,
        mode: &'static str,
        blob_sha: &'a str,
    },
    Delete {
        path: &'a str,
        mode: &'a str,
        kind: &'a str,
    },
}

/// Compute the minimal delta from `base` to `files`.
///
/// Entries identical in path, git mode, kind (`blob`) and git blob sha are skipped so the
/// GitHub tree POST body stays `O(changed files)` instead of `O(tree)`. Base entries absent from
/// `files` are deleted, including `commit` (submodule) entries; directory `tree` entries are
/// never part of `base`.
fn compute_tree_delta<'a>(
    files: &'a [GitTreeFile],
    base: &'a BTreeMap<String, BaseTreeEntry>,
) -> Vec<TreeDelta<'a>> {
    let mut local_paths: BTreeSet<&'a str> = BTreeSet::new();
    let mut delta = Vec::new();
    for (path, mode, blob_sha) in files {
        let path = path.as_str();
        local_paths.insert(path);
        let unchanged = base.get(path).is_some_and(|entry| {
            entry.kind == "blob"
                && entry.mode.as_str() == *mode
                && entry.sha.as_str() == blob_sha.as_str()
        });
        if !unchanged {
            delta.push(TreeDelta::Write {
                path,
                mode,
                blob_sha: blob_sha.as_str(),
            });
        }
    }
    for (path, entry) in base {
        if (entry.kind == "blob" || entry.kind == "commit") && !local_paths.contains(path.as_str())
        {
            delta.push(TreeDelta::Delete {
                path: path.as_str(),
                mode: entry.mode.as_str(),
                kind: entry.kind.as_str(),
            });
        }
    }
    delta
}

/// The base-tree view of a local tree already materialised remotely: every local file is a
/// `blob` entry at the git blob sha GitHub stores for it.
fn base_entries_from_files(files: &[GitTreeFile]) -> BTreeMap<String, BaseTreeEntry> {
    files
        .iter()
        .map(|(path, mode, blob_sha)| {
            (
                path.clone(),
                BaseTreeEntry {
                    mode: (*mode).to_owned(),
                    sha: blob_sha.clone(),
                    kind: "blob".to_owned(),
                },
            )
        })
        .collect()
}

/// Ancestor directory paths of `path`, excluding `path` itself.
fn path_ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(index, _)| &path[..index])
}

/// Whether a delta moves a path between blob and directory (for example blob `a` becomes
/// `a/b` or directory `a/b` becomes blob `a`).
///
/// GitHub's create-tree applies `base_tree` and the delta together, which cannot hold the same
/// path as both a blob and a directory; such a delta is sent in two steps (deletions first) so
/// the intermediate tree never carries both shapes.
fn delta_has_dir_conflict(delta: &[TreeDelta<'_>]) -> bool {
    let mut deleted: BTreeSet<&str> = BTreeSet::new();
    let mut written: BTreeSet<&str> = BTreeSet::new();
    for change in delta {
        match change {
            TreeDelta::Delete { path, .. } => {
                deleted.insert(*path);
            }
            TreeDelta::Write { path, .. } => {
                written.insert(*path);
            }
        }
    }
    if deleted.is_empty() || written.is_empty() {
        return false;
    }
    written
        .iter()
        .any(|path| path_ancestors(path).any(|prefix| deleted.contains(prefix)))
        || deleted
            .iter()
            .any(|path| path_ancestors(path).any(|prefix| written.contains(prefix)))
}

/// Create a GitHub tree from `base_tree` plus `entries` and return its sha.
async fn create_tree(
    rest: &Rest<'_>,
    trees_path: &str,
    base_tree: &str,
    entries: &[Value],
) -> Result<String, AppError> {
    let tree_new = rest
        .expect_ok(
            Method::POST,
            trees_path,
            Some(&json!({
                "base_tree": base_tree,
                "tree": entries,
            })),
        )
        .await?;
    tree_new["sha"].as_str().map(str::to_owned).ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub returned no tree sha".to_owned(),
        )
    })
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let packed = (first << 16) | (second << 8) | third;
        let index = |shift: u32| -> char {
            let value = (packed >> shift) & 0x3F;
            char::from(ALPHABET[value as usize])
        };
        out.push(index(18));
        out.push(index(12));
        out.push(if chunk.len() > 1 { index(6) } else { '=' });
        out.push(if chunk.len() > 2 { index(0) } else { '=' });
    }
    out
}

fn permission_denied(message: impl Into<String>) -> AppError {
    AppError::coded(StatusCode::FORBIDDEN, "github_permission_denied", message)
}

fn protected_branch_refused(repo: &str, branch: &str, default_branch: Option<&str>) -> AppError {
    let message = match default_branch {
        Some(default) => format!(
            "refusing to push to protected/default branch {branch:?} on {repo} (default branch: \
             {default}); push a feature branch instead"
        ),
        None => format!(
            "refusing to push to protected branch {branch:?} on {repo}; push a feature branch \
             instead"
        ),
    };
    AppError::coded(StatusCode::FORBIDDEN, "protected_branch", message).with_details(json!({
        "reason": "protected_branch",
        "branch": branch,
        "repo": repo,
        "default_branch": default_branch,
        "recovery": "push a non-protected feature branch; main, master and the default branch are refused",
    }))
}

struct Rest<'a> {
    client: &'a reqwest::Client,
    api: &'a str,
    token: &'a str,
}

impl Rest<'_> {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), AppError> {
        let url = format!("{}{path}", self.api);
        let mut request = self
            .client
            .request(method, url)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("user-agent", "coding-workspace-git")
            .bearer_auth(self.token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("the GitHub request failed: {err}"),
            )
        })?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        let body = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Ok((status, body))
    }

    async fn expect_ok(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, AppError> {
        let (status, value) = self.send(method, path, body).await?;
        if status.is_success() {
            return Ok(value);
        }
        Err(map_http_failure(status, &value, path))
    }
}

fn map_http_failure(status: StatusCode, body: &Value, path: &str) -> AppError {
    let snippet: String = body.to_string().chars().take(300).collect();
    match status {
        StatusCode::FORBIDDEN if crate::github_gateway::indicates_rate_limit(body) => {
            AppError::coded_retryable(
                StatusCode::SERVICE_UNAVAILABLE,
                "github_api_error",
                format!("GitHub rate limited {path} with HTTP 403"),
            )
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => permission_denied(format!(
            "GitHub refused {path} with HTTP {}: {snippet}",
            status.as_u16()
        )),
        StatusCode::NOT_FOUND => AppError::coded(
            StatusCode::NOT_FOUND,
            "github_not_found",
            format!("GitHub answered 404 for {path}: {snippet}"),
        ),
        StatusCode::TOO_MANY_REQUESTS => AppError::coded_retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "github_api_error",
            format!("GitHub answered 429 for {path}: {snippet}"),
        ),
        status if status.is_server_error() => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("GitHub answered {status} for {path}: {snippet}"),
        ),
        status => AppError::coded(
            status,
            "github_api_error",
            format!("GitHub answered {status} for {path}: {snippet}"),
        ),
    }
}

fn object_sha(value: &Value, what: &str) -> Result<String, AppError> {
    value["object"]["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("GitHub returned no commit sha for {what}"),
            )
        })
}

/// Maximum number of workspace commits one push materialises on the remote branch.
const MAX_PUSH_COMMITS: usize = 200;

fn non_fast_forward_error(
    repo: &str,
    remote_branch: &str,
    recorded_base: Option<&str>,
    remote_head: Option<&str>,
    cause: &str,
) -> AppError {
    let expected = recorded_base.unwrap_or("(unrecorded)");
    let message = format!(
        "non-fast-forward push refused for branch {remote_branch:?} on {repo}: {cause}; the \
         remote head is not the recorded base {expected} — fetch the remote branch, merge it \
         into your branch, then push again; do not rebase, which can drop commits that the \
         remote branch has, such as the marker that claims a lane"
    );
    AppError::coded(StatusCode::CONFLICT, "non_fast_forward", message).with_details(json!({
        "reason": "non_fast_forward",
        "recorded_base": recorded_base,
        "remote_head": remote_head,
        "branch": remote_branch,
        "repo": repo,
        "recovery": ["fetch", "merge", "push"],
        "recovery_hint": "fetch the remote branch (POST /api/git/fetch), merge it into your branch (POST /api/git/merge), then push again; do not rebase, which can drop commits of the remote branch",
    }))
}

/// Refuse a history that starts in this workspace when the repository has files the workspace
/// never held. It would delete them, although nobody here did.
async fn refuse_unseen_deletions(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    base_entries: &BTreeMap<String, BaseTreeEntry>,
) -> Result<(), AppError> {
    let paths: Vec<&str> = base_entries.keys().map(String::as_str).collect();
    let unseen: Vec<String> = sqlx::query_scalar(
        r"
        SELECT wanted.path FROM unnest($4::text[]) AS wanted(path)
        WHERE NOT EXISTS (
            SELECT 1 FROM workspace_revision_files f
            WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision <= $3
              AND f.path = wanted.path
        )
        ORDER BY wanted.path
        LIMIT 50
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(&paths)
    .fetch_all(pool)
    .await?;
    if unseen.is_empty() {
        return Ok(());
    }
    Err(AppError::coded(
        StatusCode::CONFLICT,
        "workspace_import_incomplete",
        format!(
            "nothing was pushed: the repository has files that workspace {workspace_id} never \
             held, and this push would delete them: {}",
            unseen
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
    .with_details(json!({
        "paths": unseen,
        "hint": "open a workspace from the repository (from git) and make the change there",
    })))
}

/// A remote branch compared with the head the workspace last saw there.
struct Rewind<'a> {
    repo: &'a str,
    branch: &'a str,
    seen: &'a str,
    /// `None` when the branch was deleted.
    remote_head: Option<&'a str>,
    default_branch: &'a str,
    local_head: &'a str,
}

/// Refuse a push that would bring back commits somebody removed from the remote branch.
async fn refuse_rewound(
    rest: &Rest<'_>,
    history: &History,
    rewind: &Rewind<'_>,
) -> Result<(), AppError> {
    let kept = rewind
        .remote_head
        .map_or_default(|head| history.ancestors(head));
    if kept.contains(rewind.seen) {
        return Ok(());
    }
    let local = history.ancestors(rewind.local_head);
    let returning: Vec<String> = history
        .ancestors(rewind.seen)
        .into_iter()
        .filter(|id| !kept.contains(id) && local.contains(id))
        .collect();
    if returning.is_empty() {
        return Ok(());
    }
    // The local graph can miss a connection, so GitHub decides. A deleted branch is fine once
    // its commits are on the default branch.
    let holder = rewind.remote_head.unwrap_or(rewind.default_branch);
    let path = format!(
        "/repos/{}/compare/{}...{}?per_page=1&page=2",
        rewind.repo,
        rewind.seen,
        encode_path(holder)
    );
    let (status, body) = rest.send(Method::GET, &path, None).await?;
    if status.is_success() {
        if body["merge_base_commit"]["sha"] == rewind.seen {
            return Ok(());
        }
    } else if status != StatusCode::NOT_FOUND {
        return Err(map_http_failure(status, &body, &path));
    }
    let what = if rewind.remote_head.is_some() {
        "was reset to an older commit"
    } else {
        "was deleted"
    };
    Err(AppError::coded(
        StatusCode::CONFLICT,
        "remote_branch_rewound",
        format!(
            "branch {:?} on {} {what} after this workspace last saw it at {}; this push would \
             bring the removed commits back, so nothing was pushed",
            rewind.branch, rewind.repo, rewind.seen
        ),
    )
    .with_details(json!({
        "repo": rewind.repo,
        "branch": rewind.branch,
        "last_seen_head": rewind.seen,
        "remote_head": rewind.remote_head,
        "returning_commits": returning.iter().take(20).collect::<Vec<_>>(),
        "recovery_hint": "find out why the commits were removed. To continue without them, create \
                          a workspace branch from a commit the remote still has (POST \
                          /api/git/branch, from), switch to it, make only the wanted changes \
                          again and push that branch",
    })))
}

#[allow(clippy::too_many_arguments)] // reason: records the branch's pushed remote state.
async fn record_pushed(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    branch_name: &str,
    head_commit: &super::state::CommitRow,
    pushed_commit: &str,
    repo: &str,
    base_ref: &str,
    base_commit: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        UPDATE workspace_git_branches
        SET pushed_commit = $4, pushed_revision = $5, pushed_at = now(), updated_at = now(),
            base_repo = COALESCE(base_repo, $6),
            base_ref = COALESCE(base_ref, $7),
            base_commit = COALESCE(base_commit, $8)
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(branch_name)
    .bind(pushed_commit)
    .bind(head_commit.revision)
    .bind(repo)
    .bind(base_ref)
    .bind(base_commit)
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE workspace_git_commits SET pushed_commit = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(&head_commit.commit_id)
    .bind(pushed_commit)
    .execute(pool)
    .await?;
    Ok(())
}

/// The upstream commits below `head` that `repo` already holds. The push builds on them instead of
/// recreating them, which it could not do: a workspace does not keep every byte of a commit made
/// elsewhere.
async fn present_upstream(
    rest: &Rest<'_>,
    repo: &str,
    commits: &BTreeMap<String, CommitRow>,
    head: &str,
) -> Result<BTreeSet<String>, AppError> {
    let mut present: BTreeSet<String> = BTreeSet::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = vec![head.to_owned()];
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(row) = commits.get(&id) else {
            continue;
        };
        if let Some(origin) = row.upstream_repo.as_deref() {
            let known = if origin.eq_ignore_ascii_case(repo) {
                true
            } else {
                let path = format!("/repos/{repo}/git/commits/{id}");
                let (status, body) = rest.send(Method::GET, &path, None).await?;
                if !status.is_success() && status != StatusCode::NOT_FOUND {
                    return Err(map_http_failure(status, &body, &path));
                }
                status.is_success()
            };
            if known {
                present.insert(id);
                continue;
            }
        }
        stack.extend(state::commit_parents(row));
    }
    Ok(present)
}

/// The blobs GitHub holds for one commit, so a push does not upload them again. A truncated
/// listing is still true for what it lists.
async fn commit_blobs(
    rest: &Rest<'_>,
    repo: &str,
    commit: &str,
) -> Result<BTreeSet<String>, AppError> {
    let path = format!("/repos/{repo}/git/commits/{commit}");
    let body = rest.expect_ok(Method::GET, &path, None).await?;
    let Some(tree) = body["tree"]["sha"].as_str() else {
        return Ok(BTreeSet::new());
    };
    let path = format!("/repos/{repo}/git/trees/{tree}?recursive=1");
    let listing = rest.expect_ok(Method::GET, &path, None).await?;
    Ok(listing["tree"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["type"] == "blob")
        .filter_map(|item| item["sha"].as_str().map(str::to_owned))
        .collect())
}

/// Explicitly push a committed workspace branch to an allowlisted private GitHub repository.
///
/// The push materialises the branch's real workspace commit chain (parents, author/committer,
/// message and trailers) on the remote so the remote head SHA equals the workspace head commit.
///
/// # Errors
///
/// `github_permission_denied` (403) for an off-allowlist target, `protected_branch` (403) for a
/// protected/default branch refusal before any GitHub call when the name is main/master or the
/// repository default branch, `workspace_git_dirty` (409) when the working tree has uncommitted
/// changes, `non_fast_forward` (409) when the remote head moved and is not part of the pushed
/// history or GitHub refused the ref update with 422 (naming fetch + merge as the
/// recovery), `workspace_not_found` (404), `branch_not_found` (404), `github_not_configured`
/// (503), `github_api_error` (retryable on upstream failure) or a database error.
#[allow(clippy::too_many_lines)] // reason: guards, chain upload, ref write and metadata in one flow.
pub async fn push(
    pool: &sqlx::PgPool,
    github_app: Option<&GitHubApp>,
    output_allowlist: &[String],
    tenant: &str,
    req: &GitPushRequest,
) -> Result<Value, AppError> {
    validate_repo(&req.repo)?;
    if let Some(branch) = req.branch.as_deref() {
        validate_branch_name(branch)?;
    }
    if let Some(base) = req.base.as_deref() {
        validate_ref_name(base)?;
    }
    if let Some(message) = req.message.as_deref() {
        validate_commit_message(message)?;
    }
    if !crate::allowlist::repo_allowed(output_allowlist, &req.repo) {
        return Err(permission_denied(format!(
            "{} is not on {OUTPUT_REPOS_ENV}; push is refused before any GitHub call",
            req.repo
        )));
    }
    let meta = workspace_store::get(pool, tenant, &req.workspace_id).await?;
    check_expected(&meta, req.expected_revision)?;
    let current_branch = ensure_state(pool, tenant, &meta).await?;
    state::ensure_no_operation(pool, tenant, &meta.id).await?;
    let branch_name = req.branch.clone().unwrap_or_else(|| current_branch.clone());
    let branch = get_branch(pool, tenant, &meta.id, &branch_name)
        .await?
        .ok_or_else(|| branch_not_found(&branch_name))?;
    let remote_branch = req.remote_branch.clone().unwrap_or(branch_name.clone());
    validate_branch_name(&remote_branch)?;
    if is_protected_branch(&remote_branch, None) {
        return Err(protected_branch_refused(&req.repo, &remote_branch, None));
    }
    let head_commit = match branch.head_commit.as_deref() {
        Some(commit_id) => get_commit(pool, tenant, &meta.id, commit_id)
            .await?
            .ok_or_else(|| {
                AppError::coded(
                    StatusCode::CONFLICT,
                    "branch_unborn",
                    format!("branch {branch_name:?} has no local commit to push"),
                )
            })?,
        None => {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "branch_unborn",
                format!("branch {branch_name:?} has no local commit to push"),
            ));
        }
    };
    if state::working_differs_from_revision(pool, tenant, &meta.id, head_commit.revision).await? {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "workspace_git_dirty",
            format!(
                "workspace {} has uncommitted changes relative to branch {branch_name:?} head \
                 revision {}; commit or restore before pushing",
                meta.id, head_commit.revision
            ),
        ));
    }
    let app = github_app.ok_or_else(|| {
        AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_not_configured",
            "the GitHub App is not configured, so a branch cannot be pushed".to_owned(),
        )
    })?;
    let (token, api) = app.token_and_api_for(&req.repo).await.map_err(|err| {
        AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            format!("the GitHub App installation token could not be obtained: {err}"),
        )
    })?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| {
            AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("could not build the GitHub client: {err}"),
            )
        })?;
    let rest = Rest {
        client: &client,
        api: &api,
        token: &token,
    };

    let repo_meta = rest
        .expect_ok(Method::GET, &format!("/repos/{}", req.repo), None)
        .await?;
    let default_branch = repo_meta
        .get("default_branch")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "github_api_error",
                "GitHub returned no default_branch; refusing a branch write without it".to_owned(),
            )
        })?
        .to_owned();
    if is_protected_branch(&remote_branch, Some(&default_branch)) {
        return Err(protected_branch_refused(
            &req.repo,
            &remote_branch,
            Some(&default_branch),
        ));
    }

    let upstream = UpstreamRepo::with_token(&client, &api, &token, &req.repo);
    import_check::ensure_exact(pool, tenant, &meta.id, &upstream, true).await?;

    let ref_path = format!(
        "/repos/{}/git/ref/heads/{}",
        req.repo,
        encode_path(&remote_branch)
    );
    let (ref_status, ref_body) = rest.send(Method::GET, &ref_path, None).await?;
    let remote_head = if ref_status.is_success() {
        Some(object_sha(&ref_body, &remote_branch)?)
    } else if ref_status == StatusCode::NOT_FOUND {
        None
    } else {
        return Err(map_http_failure(ref_status, &ref_body, &ref_path));
    };
    let recorded_base = branch
        .base_repo
        .as_deref()
        .filter(|repo| repo.eq_ignore_ascii_case(&req.repo))
        .and(branch.base_commit.as_deref());
    let expected_remote = branch.pushed_commit.as_deref().or(recorded_base);
    let commits_map = state::load_commits(pool, tenant, &meta.id).await?;
    let history = History::load(pool, tenant, &meta.id, &commits_map).await?;
    if let (Some(remote), Some(expected)) = (remote_head.as_deref(), expected_remote)
        && remote != expected
        && !history.is_ancestor(remote, &head_commit.commit_id)
    {
        return Err(non_fast_forward_error(
            &req.repo,
            &remote_branch,
            Some(expected),
            Some(remote),
            "the remote branch moved since the recorded base and the local branch does not contain \
             its head",
        ));
    }
    let recorded_branch = branch.base_ref.as_deref() == Some(remote_branch.as_str());
    let seen = remote_heads::seen(pool, tenant, &meta.id, &req.repo, &remote_branch)
        .await?
        .or_else(|| {
            // Pushed or fetched before the heads were recorded.
            branch
                .pushed_commit
                .clone()
                .filter(|_| branch_name == remote_branch)
                .or_else(|| recorded_base.filter(|_| recorded_branch).map(str::to_owned))
        });
    if let Some(seen) = seen.as_deref() {
        refuse_rewound(
            &rest,
            &history,
            &Rewind {
                repo: &req.repo,
                branch: &remote_branch,
                seen,
                remote_head: remote_head.as_deref(),
                default_branch: &default_branch,
                local_head: &head_commit.commit_id,
            },
        )
        .await?;
    }
    let base_ref_value = req
        .base
        .clone()
        .or_else(|| branch.base_ref.clone())
        .unwrap_or_else(|| default_branch.clone());

    // Pushing the commit already at the remote head is a no-op.
    if remote_head.as_deref() == Some(head_commit.commit_id.as_str())
        && head_commit.commit_id.len() == 40
    {
        let base_commit = remote_head.clone().unwrap_or_default();
        record_pushed(
            pool,
            tenant,
            &meta.id,
            &branch_name,
            &head_commit,
            &head_commit.commit_id,
            &req.repo,
            &base_ref_value,
            &base_commit,
        )
        .await?;
        let head = &head_commit.commit_id;
        remote_heads::saw(pool, tenant, &meta.id, &req.repo, &remote_branch, head).await?;
        return Ok(json!({
            "workspace_id": meta.id,
            "repo": req.repo,
            "branch": branch_name,
            "remote_branch": remote_branch,
            "base_commit": base_commit,
            "commit": head_commit.commit_id,
            "pushed_revision": head_commit.revision,
            "unchanged": true,
            "files_written": 0,
            "files_deleted": 0,
            "branch_created": false,
        }));
    }

    let base_commit_sha = if let Some(remote) = remote_head.clone() {
        remote
    } else if let Some(recorded) = recorded_base {
        recorded.to_owned()
    } else {
        let base_ref = req
            .base
            .as_deref()
            .or(branch.base_ref.as_deref())
            .unwrap_or(&default_branch);
        validate_ref_name(base_ref)?;
        let path = format!(
            "/repos/{}/git/ref/heads/{}",
            req.repo,
            encode_path(base_ref)
        );
        let (status, body) = rest.send(Method::GET, &path, None).await?;
        if status.is_success() {
            object_sha(&body, base_ref)?
        } else if status == StatusCode::NOT_FOUND {
            let commit_path = format!("/repos/{}/commits/{}", req.repo, encode_path(base_ref));
            let commit = rest.expect_ok(Method::GET, &commit_path, None).await?;
            commit["sha"].as_str().map(str::to_owned).ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    format!("GitHub returned no commit sha for {base_ref}"),
                )
            })?
        } else {
            return Err(map_http_failure(status, &body, &path));
        }
    };
    let commit_path = format!(
        "/repos/{}/git/commits/{}",
        req.repo,
        encode_path(&base_commit_sha)
    );
    let base_commit = rest.expect_ok(Method::GET, &commit_path, None).await?;
    let base_tree_sha = base_commit["tree"]["sha"]
        .as_str()
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("base commit {base_commit_sha} returned no tree sha"),
            )
        })?
        .to_owned();
    let tree_path = format!(
        "/repos/{}/git/trees/{}?recursive=1",
        req.repo,
        encode_path(&base_tree_sha)
    );
    let base_tree_response = rest.expect_ok(Method::GET, &tree_path, None).await?;
    if base_tree_response["truncated"].as_bool().unwrap_or(false) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "workspace_git_tree_truncated",
            "GitHub truncated the remote base tree listing; refusing to guess deletions".to_owned(),
        ));
    }
    let items = base_tree_response["tree"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if items.len() > MAX_REMOTE_TREE_ENTRIES {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "workspace_git_tree_too_large",
            format!(
                "remote base tree carries {} entries, over the {MAX_REMOTE_TREE_ENTRIES}-entry cap",
                items.len()
            ),
        ));
    }
    let mut base_entries: BTreeMap<String, BaseTreeEntry> = BTreeMap::new();
    let mut existing_blobs: BTreeSet<String> = BTreeSet::new();
    for item in &items {
        let (Some(path), Some(sha)) = (item["path"].as_str(), item["sha"].as_str()) else {
            continue;
        };
        let mode = item["mode"].as_str().unwrap_or("100644").to_owned();
        let kind = item["type"].as_str().unwrap_or("blob").to_owned();
        if kind == "blob" || kind == "commit" {
            if kind == "blob" {
                existing_blobs.insert(sha.to_owned());
            }
            base_entries.insert(
                path.to_owned(),
                BaseTreeEntry {
                    mode,
                    sha: sha.to_owned(),
                    kind,
                },
            );
        }
    }

    let present = present_upstream(&rest, &req.repo, &commits_map, &head_commit.commit_id).await?;
    for id in present.iter().filter(|id| **id != base_commit_sha) {
        existing_blobs.append(&mut commit_blobs(&rest, &req.repo, id).await?);
    }
    let chain = state::commit_chain(
        &commits_map,
        &head_commit.commit_id,
        MAX_PUSH_COMMITS,
        &present,
    );
    if chain.len() >= MAX_PUSH_COMMITS
        && let Some(first) = chain.first()
        && state::commit_parents(first)
            .iter()
            .any(|parent| commits_map.contains_key(parent) && !present.contains(parent))
    {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the branch commit chain is longer than the {MAX_PUSH_COMMITS}-commit push cap"
            ),
        ));
    }
    let mut uploaded_blobs: BTreeMap<String, String> = BTreeMap::new();
    let mut tree_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut created: BTreeMap<String, String> = BTreeMap::new();
    // (base_tree sha, base tree entries) for the next commit in the chain: the first commit
    // deltas against the remote base tree, every later commit against the tree just created.
    let mut previous_tree: Option<(String, BTreeMap<String, BaseTreeEntry>)> = None;
    let mut head_paths: BTreeSet<String> = BTreeSet::new();
    if present.contains(&head_commit.commit_id) {
        // The branch head is an upstream commit: only the ref has to move.
        created.insert(head_commit.commit_id.clone(), head_commit.commit_id.clone());
        let tree = TreeSource::Revision(head_commit.revision);
        head_paths = state::load_tree_meta(pool, tenant, &meta.id, tree)
            .await?
            .into_iter()
            .map(|row| row.path)
            .collect();
    }
    let mut files_written = 0usize;
    let blob_path = format!("/repos/{}/git/blobs", req.repo);
    let trees_path = format!("/repos/{}/git/trees", req.repo);
    let commits_path = format!("/repos/{}/git/commits", req.repo);
    if let Some(first) = chain.first()
        && first.upstream_repo.is_none()
        && state::commit_parents(first).is_empty()
    {
        refuse_unseen_deletions(pool, tenant, &meta.id, first.revision, &base_entries).await?;
    }
    for commit in &chain {
        let meta_rows = state::load_tree_meta(
            pool,
            tenant,
            &meta.id,
            TreeSource::Revision(commit.revision),
        )
        .await?;
        let meta_by_path: BTreeMap<&str, &state::TreeMetaRow> = meta_rows
            .iter()
            .map(|row| (row.path.as_str(), row))
            .collect();
        head_paths = meta_rows.iter().map(|row| row.path.clone()).collect();
        let (local_tree_sha, files) = state::git_tree_entries_from_meta(&meta_rows)?;
        if files.len() > MAX_PUSH_BLOBS {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                format!(
                    "push carries {} files, over the {MAX_PUSH_BLOBS}-file cap",
                    files.len()
                ),
            ));
        }
        let github_tree_sha = if let Some(cached) = tree_cache.get(&local_tree_sha) {
            cached.clone()
        } else {
            let (base_tree, base_map): (&str, &BTreeMap<String, BaseTreeEntry>) =
                match &previous_tree {
                    Some((sha, map)) => (sha.as_str(), map),
                    None => (base_tree_sha.as_str(), &base_entries),
                };
            let delta = compute_tree_delta(&files, base_map);
            let mut write_entries: Vec<Value> = Vec::new();
            let mut delete_entries: Vec<Value> = Vec::new();
            for change in &delta {
                match change {
                    TreeDelta::Write {
                        path,
                        mode,
                        blob_sha,
                    } => {
                        let remote_sha: String = if let Some(sha) = uploaded_blobs.get(*blob_sha) {
                            sha.clone()
                        } else if existing_blobs.contains(*blob_sha) {
                            (*blob_sha).to_owned()
                        } else {
                            let Some(row) = meta_by_path.get(*path) else {
                                continue;
                            };
                            let Some(data) = state::load_blob(pool, tenant, &row.sha256).await?
                            else {
                                return Err(workspace_store::blob_missing(
                                    &meta.id,
                                    Some(&row.sha256),
                                    path,
                                ));
                            };
                            let blob = rest
                                .expect_ok(
                                    Method::POST,
                                    &blob_path,
                                    Some(&json!({
                                        "content": base64_encode(&data),
                                        "encoding": "base64",
                                    })),
                                )
                                .await?;
                            let sha = blob["sha"].as_str().ok_or_else(|| {
                                AppError::coded(
                                    StatusCode::BAD_GATEWAY,
                                    "github_api_error",
                                    format!("GitHub returned no blob sha for {path}"),
                                )
                            })?;
                            uploaded_blobs.insert((*blob_sha).to_owned(), sha.to_owned());
                            files_written += 1;
                            sha.to_owned()
                        };
                        write_entries.push(json!({
                            "path": *path,
                            "mode": *mode,
                            "type": "blob",
                            "sha": remote_sha,
                        }));
                    }
                    TreeDelta::Delete { path, mode, kind } => {
                        delete_entries.push(json!({
                            "path": *path,
                            "mode": *mode,
                            "type": *kind,
                            "sha": null,
                        }));
                    }
                }
            }
            let sha = if write_entries.is_empty() && delete_entries.is_empty() {
                base_tree.to_owned()
            } else if delete_entries.is_empty() {
                create_tree(&rest, &trees_path, base_tree, &write_entries).await?
            } else if write_entries.is_empty() || !delta_has_dir_conflict(&delta) {
                let mut combined = delete_entries;
                combined.extend(write_entries);
                create_tree(&rest, &trees_path, base_tree, &combined).await?
            } else {
                let after_deletes =
                    create_tree(&rest, &trees_path, base_tree, &delete_entries).await?;
                create_tree(&rest, &trees_path, &after_deletes, &write_entries).await?
            };
            if sha != local_tree_sha {
                return Err(AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    format!(
                        "GitHub created tree {sha} that does not match the workspace tree \
                         {local_tree_sha}"
                    ),
                ));
            }
            tree_cache.insert(local_tree_sha.clone(), sha.clone());
            sha
        };
        previous_tree = Some((github_tree_sha.clone(), base_entries_from_files(&files)));
        let mut parents: Vec<String> = Vec::new();
        // A commit made elsewhere that this repository lacks is recreated as a snapshot, so it
        // and everything built on it get other ids here than in the workspace.
        let mut rewritten = commit.upstream_repo.is_some();
        for declared in state::commit_parents(commit) {
            if let Some(created_sha) = created.get(&declared) {
                rewritten |= *created_sha != declared;
                parents.push(created_sha.clone());
            } else if commit.upstream_repo.is_some() && !present.contains(&declared) {
                // Its real parent is not in this repository either.
            } else if declared.len() == 40 && declared.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                parents.push(declared);
            } else if commits_map.contains_key(&declared) {
                return Err(AppError::coded(
                    StatusCode::CONFLICT,
                    "workspace_git_chain_incomplete",
                    format!(
                        "parent commit {declared} of {} is not part of the pushed chain",
                        commit.commit_id
                    ),
                ));
            }
        }
        let built = git_checkout::build_commit(
            &local_tree_sha,
            &parents,
            &commit.message,
            commit.author.as_deref(),
            commit.committer.as_deref(),
            commit.created_at_epoch,
        )?;
        let author_date =
            crate::routes::sessions::engine::model::format_utc_timestamp(commit.created_at_epoch);
        let new_commit = rest
            .expect_ok(
                Method::POST,
                &commits_path,
                Some(&json!({
                    "message": built.message,
                    "tree": github_tree_sha,
                    "parents": parents,
                    "author": {
                        "name": built.author_name,
                        "email": built.author_email,
                        "date": author_date,
                    },
                    "committer": {
                        "name": built.committer_name,
                        "email": built.committer_email,
                        "date": author_date,
                    },
                })),
            )
            .await?;
        let new_sha = new_commit["sha"]
            .as_str()
            .ok_or_else(|| {
                AppError::coded(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub returned no commit sha".to_owned(),
                )
            })?
            .to_owned();
        if commit.commit_id.len() == 40 && !rewritten && new_sha != commit.commit_id {
            return Err(AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!(
                    "GitHub created commit {new_sha} that does not match the workspace commit {}",
                    commit.commit_id
                ),
            ));
        }
        created.insert(commit.commit_id.clone(), new_sha);
    }
    let pushed_commit = created
        .get(&head_commit.commit_id)
        .cloned()
        .ok_or_else(|| {
            AppError::Unavailable(
                "the workspace head commit was not materialised during push".to_owned(),
            )
        })?;
    if remote_head.is_some() {
        let patch_path = format!(
            "/repos/{}/git/refs/heads/{}",
            req.repo,
            encode_path(&remote_branch)
        );
        let (status, body) = rest
            .send(
                Method::PATCH,
                &patch_path,
                Some(&json!({"sha": pushed_commit.clone(), "force": false})),
            )
            .await?;
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            return Err(non_fast_forward_error(
                &req.repo,
                &remote_branch,
                expected_remote.or(Some(base_commit_sha.as_str())),
                None,
                "GitHub refused the ref update because the branch moved (HTTP 422)",
            ));
        }
        if !status.is_success() {
            return Err(map_http_failure(status, &body, &patch_path));
        }
    } else {
        let create_path = format!("/repos/{}/git/refs", req.repo);
        let (status, body) = rest
            .send(
                Method::POST,
                &create_path,
                Some(&json!({
                    "ref": format!("refs/heads/{remote_branch}"),
                    "sha": pushed_commit.clone(),
                })),
            )
            .await?;
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            return Err(non_fast_forward_error(
                &req.repo,
                &remote_branch,
                recorded_base,
                None,
                "GitHub refused to create the ref because it already exists (HTTP 422)",
            ));
        }
        if !status.is_success() {
            return Err(map_http_failure(status, &body, &create_path));
        }
    }
    let files_deleted = base_entries
        .iter()
        .filter(|(path, entry)| entry.kind == "blob" && !head_paths.contains(path.as_str()))
        .count();
    record_pushed(
        pool,
        tenant,
        &meta.id,
        &branch_name,
        &head_commit,
        &pushed_commit,
        &req.repo,
        &base_ref_value,
        &base_commit_sha,
    )
    .await?;
    remote_heads::saw(
        pool,
        tenant,
        &meta.id,
        &req.repo,
        &remote_branch,
        &pushed_commit,
    )
    .await?;

    Ok(json!({
        "workspace_id": meta.id,
        "repo": req.repo,
        "branch": branch_name,
        "remote_branch": remote_branch,
        "base_commit": base_commit_sha,
        "commit": pushed_commit,
        "pushed_revision": head_commit.revision,
        "unchanged": false,
        "files_written": files_written,
        "files_deleted": files_deleted,
        "branch_created": remote_head.is_none(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_encode_path_segments_and_slashes_are_kept() {
        assert_eq!(encode_path("feature/x y"), "feature/x%20y");
        assert_eq!(encode_path("a?b#c"), "a%3Fb%23c");
    }

    #[test]
    fn a_rate_limited_403_is_retryable_and_a_refused_one_is_not() {
        let answer = |message: &str| {
            map_http_failure(
                StatusCode::FORBIDDEN,
                &json!({"message": message}),
                "/repos/x",
            )
        };
        assert!(matches!(
            answer("API rate limit exceeded for installation ID 1."),
            AppError::Coded {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "github_api_error",
                retryable: true,
                ..
            }
        ));
        assert!(matches!(
            answer("Resource not accessible by integration"),
            AppError::Coded {
                status: StatusCode::FORBIDDEN,
                code: "github_permission_denied",
                retryable: false,
                ..
            }
        ));
    }

    #[test]
    fn base64_matches_known_vector() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b""), "");
    }

    fn base_entry(mode: &str, sha: &str, kind: &str) -> BaseTreeEntry {
        BaseTreeEntry {
            mode: mode.to_owned(),
            sha: sha.to_owned(),
            kind: kind.to_owned(),
        }
    }

    fn file(path: &str, mode: &'static str, sha: &str) -> GitTreeFile {
        (path.to_owned(), mode, sha.to_owned())
    }

    #[test]
    fn delta_skips_unchanged_and_emits_modified_added_deleted() {
        let base = BTreeMap::from([
            ("keep.txt".to_owned(), base_entry("100644", "aaa", "blob")),
            ("edit.txt".to_owned(), base_entry("100644", "old", "blob")),
            ("gone.txt".to_owned(), base_entry("100755", "bbb", "blob")),
            ("sub".to_owned(), base_entry("160000", "ccc", "commit")),
        ]);
        let files = vec![
            file("keep.txt", "100644", "aaa"),
            file("edit.txt", "100644", "new"),
            file("added.txt", "120000", "ddd"),
        ];
        let delta = compute_tree_delta(&files, &base);
        assert_eq!(
            delta,
            vec![
                TreeDelta::Write {
                    path: "edit.txt",
                    mode: "100644",
                    blob_sha: "new",
                },
                TreeDelta::Write {
                    path: "added.txt",
                    mode: "120000",
                    blob_sha: "ddd",
                },
                TreeDelta::Delete {
                    path: "gone.txt",
                    mode: "100755",
                    kind: "blob",
                },
                TreeDelta::Delete {
                    path: "sub",
                    mode: "160000",
                    kind: "commit",
                },
            ]
        );
    }

    #[test]
    fn delta_treats_mode_change_and_submodule_replacement_as_writes() {
        let base = BTreeMap::from([
            ("run.sh".to_owned(), base_entry("100644", "aaa", "blob")),
            ("link".to_owned(), base_entry("120000", "bbb", "blob")),
            ("mod".to_owned(), base_entry("160000", "ccc", "commit")),
        ]);
        let files = vec![
            file("run.sh", "100755", "aaa"),
            file("link", "100644", "bbb"),
            file("mod", "100644", "ddd"),
        ];
        let delta = compute_tree_delta(&files, &base);
        assert_eq!(delta.len(), 3);
        assert!(
            delta
                .iter()
                .all(|change| matches!(change, TreeDelta::Write { .. }))
        );
    }

    #[test]
    fn delta_is_empty_when_local_matches_base() {
        let base = BTreeMap::from([
            ("a.txt".to_owned(), base_entry("100644", "aaa", "blob")),
            ("bin/run".to_owned(), base_entry("100755", "bbb", "blob")),
        ]);
        let files = vec![
            file("a.txt", "100644", "aaa"),
            file("bin/run", "100755", "bbb"),
        ];
        let delta = compute_tree_delta(&files, &base);
        assert_eq!(delta.len(), 0);
        assert!(!delta_has_dir_conflict(&delta));
    }

    #[test]
    fn delta_from_empty_local_tree_deletes_base_entries() {
        let base = BTreeMap::from([
            ("a.txt".to_owned(), base_entry("100644", "aaa", "blob")),
            ("b.txt".to_owned(), base_entry("100644", "bbb", "blob")),
        ]);
        let files: Vec<GitTreeFile> = Vec::new();
        let delta = compute_tree_delta(&files, &base);
        assert_eq!(
            delta,
            vec![
                TreeDelta::Delete {
                    path: "a.txt",
                    mode: "100644",
                    kind: "blob",
                },
                TreeDelta::Delete {
                    path: "b.txt",
                    mode: "100644",
                    kind: "blob",
                },
            ]
        );
    }

    #[test]
    fn dir_conflict_detects_file_directory_transitions() {
        let file_to_dir = vec![
            TreeDelta::Delete {
                path: "a",
                mode: "100644",
                kind: "blob",
            },
            TreeDelta::Write {
                path: "a/b.txt",
                mode: "100644",
                blob_sha: "x",
            },
        ];
        assert!(delta_has_dir_conflict(&file_to_dir));
        let dir_to_file = vec![
            TreeDelta::Delete {
                path: "a/b.txt",
                mode: "100644",
                kind: "blob",
            },
            TreeDelta::Write {
                path: "a",
                mode: "100644",
                blob_sha: "x",
            },
        ];
        assert!(delta_has_dir_conflict(&dir_to_file));
        let siblings = vec![
            TreeDelta::Delete {
                path: "ab",
                mode: "100644",
                kind: "blob",
            },
            TreeDelta::Write {
                path: "abc",
                mode: "100644",
                blob_sha: "x",
            },
        ];
        assert!(!delta_has_dir_conflict(&siblings));
        let edits = vec![
            TreeDelta::Delete {
                path: "old.txt",
                mode: "100644",
                kind: "blob",
            },
            TreeDelta::Write {
                path: "new.txt",
                mode: "100644",
                blob_sha: "x",
            },
        ];
        assert!(!delta_has_dir_conflict(&edits));
    }

    #[test]
    fn base_entries_from_files_carries_modes_and_blob_shas() {
        let files = vec![file("a.txt", "100644", "aaa"), file("run", "100755", "bbb")];
        let base = base_entries_from_files(&files);
        assert_eq!(base.len(), 2);
        assert_eq!(
            base.get("a.txt"),
            Some(&base_entry("100644", "aaa", "blob"))
        );
        assert_eq!(base.get("run"), Some(&base_entry("100755", "bbb", "blob")));
    }
}
