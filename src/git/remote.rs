//! Explicit workspace fetch (read from an allowlisted GitHub source repository) and push
//! (write a committed workspace branch to an allowlisted GitHub output repository).
//!
//! Fetch reuses [`crate::workspace_git::fetch_tree`] (the same App auth, source allowlist and
//! archive caps as workspace import). Push is only reachable through the dedicated explicit
//! request, requires the branch to be on the output allowlist (public and private repositories
//! alike), refuses protected/default branches and refuses to overwrite a remote head that moved
//! since the recorded base/push. No other workspace git action touches GitHub.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::Method;
use serde_json::{Value, json};

use crate::allowlist::OUTPUT_REPOS_ENV;
use crate::deliver::git_blob_sha1;
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::github_gateway::is_protected_branch;
use crate::workspace::TreeFile;
use crate::workspace_store::{self, ImportBase};

use super::state::{
    self, BranchRow, GitFetchRequest, GitPushRequest, NewCommit, SnapshotBase, TreeSource,
    branch_not_found, check_expected, ensure_state, get_branch, get_commit, insert_commit_tx,
    local_commit_id_v2, validate_author, validate_branch_name, validate_commit_message,
    validate_ref_name, validate_repo,
};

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

/// Fetch a GitHub ref tree into a workspace branch, recording the remote base metadata.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), `source_repo_not_allowed` (400),
/// `workspace_git_not_configured` (503), `workspace_git_not_found`/`workspace_git_unavailable`,
/// `branch_not_found` (404), `git_invalid` (400) or a database error.
#[allow(clippy::too_many_lines)] // reason: validate, fetch, import, record metadata in one flow.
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

    let fetched =
        crate::workspace_git::fetch_tree(github_app, allowlist, &req.repo, &req.git_ref).await?;
    let entries: Vec<String> = fetched.tree.keys().cloned().collect();
    let base = ImportBase {
        repo: &req.repo,
        git_ref: Some(&req.git_ref),
        commit: &fetched.commit,
        root: "",
        entries: &entries,
    };
    let update_working = req.switch || branch_name == current_branch;
    let (outcome_revision, imported, replaced, existing_skipped, files, bytes) = if update_working {
        let outcome = workspace_store::import(
            pool,
            tenant,
            &meta.id,
            req.expected_revision,
            &fetched.tree,
            true,
            Some(&base),
        )
        .await?;
        (
            outcome.revision,
            outcome.imported,
            outcome.replaced,
            outcome.existing_skipped,
            outcome.files,
            outcome.bytes,
        )
    } else {
        let revision = state::snapshot_tree(
            pool,
            tenant,
            &meta.id,
            req.expected_revision,
            &fetched.tree,
            SnapshotBase {
                repo: &req.repo,
                git_ref: Some(&req.git_ref),
                commit: &fetched.commit,
                entries: &entries,
            },
        )
        .await?;
        (revision, fetched.tree.len(), 0, 0, meta.files, meta.bytes)
    };

    let message = format!("fetch {}@{}", req.repo, req.git_ref);
    validate_commit_message(&message)?;
    validate_author(Some("coding-git"))?;
    let mut tx = pool.begin().await?;
    let branch: Option<BranchRow> = sqlx::query_as(
        r#"
        SELECT name,
               head_commit,
               base_repo,
               base_ref,
               base_commit,
               pushed_commit,
               pushed_revision,
               to_char(pushed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS pushed_at,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspace_git_branches
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
        FOR UPDATE
        "#,
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&branch_name)
    .fetch_optional(&mut *tx)
    .await?;
    let old_head = branch.as_ref().and_then(|row| row.head_commit.clone());
    let old_head_revision: Option<i64> = match old_head.as_deref() {
        Some(commit_id) => {
            let row: Option<(i64,)> = sqlx::query_as(
                "SELECT revision FROM workspace_git_commits \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3",
            )
            .bind(tenant)
            .bind(&meta.id)
            .bind(commit_id)
            .fetch_optional(&mut *tx)
            .await?;
            row.map(|(revision,)| revision)
        }
        None => None,
    };
    let new_head = if old_head.is_some() && old_head_revision == Some(outcome_revision) {
        old_head.clone()
    } else {
        let parents: Vec<String> = old_head.clone().into_iter().collect();
        let commit_id = local_commit_id_v2(
            tenant,
            &meta.id,
            &branch_name,
            &parents,
            outcome_revision,
            &message,
            Some("coding-git"),
            Some("coding-git"),
            &[],
        );
        insert_commit_tx(
            &mut tx,
            tenant,
            &meta.id,
            NewCommit {
                commit_id: &commit_id,
                branch: &branch_name,
                parent_commit: old_head.as_deref(),
                parents: &parents,
                revision: outcome_revision,
                message: &message,
                author: Some("coding-git"),
                committer: Some("coding-git"),
                trailers: &[],
            },
        )
        .await?;
        let label = format!(
            "git:{branch_name}:fetch:{}",
            &commit_id[..12.min(commit_id.len())]
        );
        let label: String = label.chars().take(200).collect();
        sqlx::query(
            "UPDATE workspace_revisions SET label = $4 \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(outcome_revision)
        .bind(&label)
        .execute(&mut *tx)
        .await?;
        Some(commit_id)
    };
    if branch.is_some() {
        sqlx::query(
            r"
            UPDATE workspace_git_branches
            SET head_commit = $4, base_repo = $5, base_ref = $6, base_commit = $7,
                updated_at = now()
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = $3
            ",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(&branch_name)
        .bind(new_head.as_deref())
        .bind(&req.repo)
        .bind(&req.git_ref)
        .bind(&fetched.commit)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            r"
            INSERT INTO workspace_git_branches
                (tenant_id, workspace_id, name, head_commit, base_repo, base_ref, base_commit)
            VALUES ($1, $2::uuid, $3, $4, $5, $6, $7)
            ",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(&branch_name)
        .bind(new_head.as_deref())
        .bind(&req.repo)
        .bind(&req.git_ref)
        .bind(&fetched.commit)
        .execute(&mut *tx)
        .await?;
    }
    if req.switch {
        sqlx::query(
            "UPDATE workspace_git_state SET current_branch = $3, updated_at = now() \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid",
        )
        .bind(tenant)
        .bind(&meta.id)
        .bind(&branch_name)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let status_value = state::status(
        pool,
        tenant,
        &state::GitStatusRequest {
            workspace_id: meta.id.clone(),
            branch: Some(branch_name.clone()),
        },
    )
    .await?;
    let skipped = serde_json::to_value(&fetched.skipped).unwrap_or(Value::Array(Vec::new()));
    Ok(json!({
        "workspace_id": meta.id,
        "repo": req.repo,
        "ref": req.git_ref,
        "fetched_commit": fetched.commit,
        "branch": branch_name,
        "switched": req.switch,
        "revision": outcome_revision,
        "imported": imported,
        "replaced": replaced,
        "existing_skipped": existing_skipped,
        "files": files,
        "bytes": bytes,
        "skipped": skipped,
        "status": status_value,
    }))
}

/// Explicitly push a committed workspace branch to an allowlisted private GitHub repository.
///
/// # Errors
///
/// `github_permission_denied` (403) for an off-allowlist target, `protected_branch` (403) for a
/// protected/default branch refusal before any GitHub call when the name is main/master or the
/// repository default branch, `workspace_git_dirty` (409) when the working tree has uncommitted
/// changes, `non_fast_forward` (409) when the remote head moved (naming fetch + merge/rebase as
/// the recovery), `workspace_not_found` (404), `branch_not_found` (404),
/// `github_not_configured` (503), `github_api_error` (retryable on upstream failure) or a
/// database error.
#[allow(clippy::too_many_lines)] // reason: guards, remote tree diff, blob/commit/ref writes, metadata.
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
    let tree = state::load_tree(
        pool,
        tenant,
        &meta.id,
        TreeSource::Revision(head_commit.revision),
    )
    .await?;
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
    if let (Some(remote), Some(expected)) = (remote_head.as_deref(), expected_remote)
        && remote != expected
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "non_fast_forward",
            format!(
                "non-fast-forward push refused: remote branch {remote_branch:?} on {} is at \
                 {remote}, not the recorded base {expected}; fetch the remote branch, merge or \
                 rebase it into your branch, then push again",
                req.repo
            ),
        )
        .with_details(json!({
            "reason": "non_fast_forward",
            "recorded_base": expected,
            "remote_head": remote,
            "branch": remote_branch,
            "recovery": ["fetch", "merge", "rebase", "push"],
            "recovery_hint": "fetch the remote branch (POST /api/git/fetch), merge or rebase it into your branch (POST /api/git/merge or POST /api/git/rebase), then push again",
        })));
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
    let mut base_entries: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for item in &items {
        let (Some(path), Some(sha)) = (item["path"].as_str(), item["sha"].as_str()) else {
            continue;
        };
        let mode = item["mode"].as_str().unwrap_or("100644").to_owned();
        let kind = item["type"].as_str().unwrap_or("blob").to_owned();
        if kind == "blob" || kind == "commit" {
            base_entries.insert(path.to_owned(), (sha.to_owned(), mode, kind));
        }
    }
    let mut to_upload: Vec<(&str, &TreeFile, &'static str, String)> = Vec::new();
    for (path, file) in &tree {
        let mode = if file.symlink {
            "120000"
        } else if file.executable {
            "100755"
        } else {
            "100644"
        };
        let sha = git_blob_sha1(&file.data);
        if let Some((base_sha, base_mode, _)) = base_entries.get(path)
            && base_sha == &sha
            && base_mode == mode
        {
            continue;
        }
        to_upload.push((path.as_str(), file, mode, sha));
    }
    if to_upload.len() > MAX_PUSH_BLOBS {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "push carries {} changed files, over the {MAX_PUSH_BLOBS}-file cap",
                to_upload.len()
            ),
        ));
    }
    let mut entries: Vec<Value> = Vec::new();
    let mut deleted = 0usize;
    for (path, (_, mode, kind)) in &base_entries {
        if kind == "blob" && !tree.contains_key(path) {
            entries.push(json!({
                "path": path,
                "mode": mode,
                "type": "blob",
                "sha": Value::Null,
            }));
            deleted += 1;
        }
    }
    let mut written = 0usize;
    for (path, file, mode, _) in &to_upload {
        let blob_path = format!("/repos/{}/git/blobs", req.repo);
        let blob = rest
            .expect_ok(
                Method::POST,
                &blob_path,
                Some(&json!({
                    "content": base64_encode(&file.data),
                    "encoding": "base64",
                })),
            )
            .await?;
        let blob_sha = blob["sha"].as_str().ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("GitHub returned no blob sha for {path}"),
            )
        })?;
        entries.push(json!({
            "path": path,
            "mode": mode,
            "type": "blob",
            "sha": blob_sha,
        }));
        written += 1;
    }

    let pushed_commit = if entries.is_empty() {
        base_commit_sha.clone()
    } else {
        let tree_new = rest
            .expect_ok(
                Method::POST,
                &format!("/repos/{}/git/trees", req.repo),
                Some(&json!({"base_tree": base_tree_sha, "tree": entries})),
            )
            .await?;
        let new_tree_sha = tree_new["sha"].as_str().ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                "GitHub returned no tree sha".to_owned(),
            )
        })?;
        let message = req
            .message
            .clone()
            .unwrap_or_else(|| head_commit.message.clone());
        validate_commit_message(&message)?;
        let new_commit = rest
            .expect_ok(
                Method::POST,
                &format!("/repos/{}/git/commits", req.repo),
                Some(&json!({
                    "message": message,
                    "tree": new_tree_sha,
                    "parents": [base_commit_sha],
                })),
            )
            .await?;
        let new_sha = new_commit["sha"].as_str().ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                "GitHub returned no commit sha".to_owned(),
            )
        })?;
        if remote_head.is_some() {
            let patch_path = format!(
                "/repos/{}/git/refs/heads/{}",
                req.repo,
                encode_path(&remote_branch)
            );
            rest.expect_ok(
                Method::PATCH,
                &patch_path,
                Some(&json!({"sha": new_sha, "force": false})),
            )
            .await?;
        } else {
            let create_path = format!("/repos/{}/git/refs", req.repo);
            rest.expect_ok(
                Method::POST,
                &create_path,
                Some(&json!({
                    "ref": format!("refs/heads/{remote_branch}"),
                    "sha": new_sha,
                })),
            )
            .await?;
        }
        new_sha.to_owned()
    };
    if entries.is_empty() && remote_head.is_none() {
        let create_path = format!("/repos/{}/git/refs", req.repo);
        rest.expect_ok(
            Method::POST,
            &create_path,
            Some(&json!({
                "ref": format!("refs/heads/{remote_branch}"),
                "sha": pushed_commit,
            })),
        )
        .await?;
    }
    let unchanged = entries.is_empty();

    let base_ref_value = req
        .base
        .clone()
        .or_else(|| branch.base_ref.clone())
        .unwrap_or_else(|| default_branch.clone());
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
    .bind(&meta.id)
    .bind(&branch_name)
    .bind(&pushed_commit)
    .bind(head_commit.revision)
    .bind(&req.repo)
    .bind(&base_ref_value)
    .bind(&base_commit_sha)
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE workspace_git_commits SET pushed_commit = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3",
    )
    .bind(tenant)
    .bind(&meta.id)
    .bind(&head_commit.commit_id)
    .bind(&pushed_commit)
    .execute(pool)
    .await?;

    Ok(json!({
        "workspace_id": meta.id,
        "repo": req.repo,
        "branch": branch_name,
        "remote_branch": remote_branch,
        "base_commit": base_commit_sha,
        "commit": pushed_commit,
        "pushed_revision": head_commit.revision,
        "unchanged": unchanged,
        "files_written": written,
        "files_deleted": deleted,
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
    fn base64_matches_known_vector() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b""), "");
    }
}
