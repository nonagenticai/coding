//! Seed a workspace from a GitHub repository: one tarball request with the App installation
//! token, bounded and validated through the same archive rules a Pod uses.
//!
//! The repository must be on `CODING_SOURCE_REPOS` — the read allowlist (`owner/name` or
//! `owner/*`) — checked before any GitHub call. Delivery's write allowlist and the create-org
//! list are different authorities and are never consulted here. The tarball is
//! streamed with a hard byte cap; redirects are followed only to GitHub's own hosts, with the
//! installation token re-attached explicitly (the HTTP client strips credentials across hosts).

#[path = "git/state.rs"]
pub mod state;

#[path = "git/remote.rs"]
pub mod remote;

#[path = "git/pr_validation.rs"]
pub mod pr_validation;

use std::time::Duration;

use axum::http::StatusCode;
use reqwest::{Method, StatusCode as HttpStatus, redirect};
use serde_json::Value;

use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::limits;
use crate::source_archive::{self, REASON_UNSAFE_SYMLINK, SkippedEntry};
use crate::workspace::{Tree, TreeFile, validate_path};

/// The largest tarball accepted from GitHub (compressed), matching the upload archive cap.
pub const MAX_GIT_TARBALL_BYTES: usize = limits::MAX_COMPRESSED_BYTES;

/// A validated repository tree with the entries skipped per entry (oversize, unsupported, or
/// unsafe symlinks).
pub struct FetchedTree {
    pub commit: String,
    pub tree: Tree,
    pub skipped: Vec<SkippedEntry>,
}

/// Validate an `owner/name` repository shape.
fn validate_repo(repo: &str) -> Result<(), AppError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.repo must be exactly `owner/name`",
        ));
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    if owner_ok && name_ok && !repo.contains("..") {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("input.from.repo {repo:?} is not a valid owner/name repository"),
        ))
    }
}

fn git_error(code: &'static str, status: StatusCode, message: impl Into<String>) -> AppError {
    AppError::coded(status, code, message)
}

/// Fetch a repository at a ref and return its commit, tree and skipped-entry report.
///
/// # Errors
///
/// `source_repo_not_allowed` (400), `workspace_git_not_configured` (503),
/// `workspace_git_not_found` (404), `workspace_git_unavailable` (502), and
/// `workspace_invalid`/`workspace_too_large` for a tree that breaks a rule.
pub async fn fetch_tree(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
) -> Result<FetchedTree, AppError> {
    validate_repo(repo)?;
    if !crate::allowlist::repo_allowed(allowlist, repo) {
        return Err(git_error(
            "source_repo_not_allowed",
            StatusCode::BAD_REQUEST,
            format!(
                "{repo} is not on {}; a workspace may only import an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
        ));
    }
    if git_ref.is_empty() || git_ref.len() > 255 || git_ref.contains(char::is_whitespace) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.ref must be 1..=255 non-whitespace characters",
        ));
    }
    let app = github_app.ok_or_else(|| {
        git_error(
            "workspace_git_not_configured",
            StatusCode::SERVICE_UNAVAILABLE,
            "the GitHub App is not configured, so a repository cannot be imported",
        )
    })?;
    let (token, api) = app
        .token_and_api_for(repo)
        .await
        .map_err(|err| git_error("github_app_error", StatusCode::BAD_GATEWAY, err))?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(redirect::Policy::none())
        .build()
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not build the GitHub client: {err}"),
            )
        })?;

    let commit = resolve_commit(&client, &api, &token, repo, git_ref).await?;
    let tarball = download_tarball(&client, &api, &token, repo, &commit).await?;
    let imported = tree_from_tarball(&tarball)?;
    Ok(FetchedTree {
        commit,
        tree: imported.tree,
        skipped: imported.skipped,
    })
}

/// A selectively materialised repository tree: every blob path from the git-tree listing is
/// present (so existence checks are exact), while contents are fetched only for the named paths
/// plus the issue templates.
pub struct SelectiveTree {
    pub commit: String,
    pub tree: Tree,
    /// The listing was truncated by GitHub, or a needed content blob was skipped by a cap.
    pub truncated: bool,
}

struct ListedBlob {
    path: String,
    sha: String,
    size: u64,
    executable: bool,
    symlink: bool,
}

/// The most concurrent blob reads for a selective tree.
const SELECTIVE_CONTENT_CONCURRENCY: usize = 4;

/// Fetch the repository's complete path list at `git_ref` and only the contents of
/// `content_paths` and `.github/ISSUE_TEMPLATE/**`, instead of downloading the whole tarball.
///
/// # Errors
///
/// The same classes as [`fetch_tree`], plus `workspace_git_unavailable` for a failed blob read.
#[allow(clippy::too_many_lines)]
pub async fn fetch_tree_with_paths(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
    content_paths: &[String],
) -> Result<SelectiveTree, AppError> {
    validate_repo(repo)?;
    if !crate::allowlist::repo_allowed(allowlist, repo) {
        return Err(git_error(
            "source_repo_not_allowed",
            StatusCode::BAD_REQUEST,
            format!(
                "{repo} is not on {}; a workspace may only import an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
        ));
    }
    if git_ref.is_empty() || git_ref.len() > 255 || git_ref.contains(char::is_whitespace) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.ref must be 1..=255 non-whitespace characters",
        ));
    }
    let app = github_app.ok_or_else(|| {
        git_error(
            "workspace_git_not_configured",
            StatusCode::SERVICE_UNAVAILABLE,
            "the GitHub App is not configured, so a repository cannot be imported",
        )
    })?;
    let (token, api) = app
        .token_and_api_for(repo)
        .await
        .map_err(|err| git_error("github_app_error", StatusCode::BAD_GATEWAY, err))?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(redirect::Policy::none())
        .build()
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not build the GitHub client: {err}"),
            )
        })?;
    let commit = resolve_commit(&client, &api, &token, repo, git_ref).await?;
    let url = format!("{api}/repos/{repo}/git/trees/{commit}?recursive=1");
    let response = client
        .get(&url)
        .bearer_auth(&token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not list the tree for {repo}@{commit}: {err}"),
            )
        })?;
    if !response.status().is_success() {
        return Err(git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!(
                "GitHub answered {} for the tree of {repo}@{commit}",
                response.status()
            ),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("GitHub returned an unreadable tree for {repo}@{commit}: {err}"),
        )
    })?;
    let mut truncated = body["truncated"].as_bool().unwrap_or(false);
    let mut entries: Vec<ListedBlob> = Vec::new();
    if let Some(items) = body["tree"].as_array() {
        for item in items {
            if item["type"].as_str() != Some("blob") {
                continue;
            }
            let Some(path) = item["path"].as_str() else {
                continue;
            };
            let mode = item["mode"].as_str().unwrap_or("100644");
            entries.push(ListedBlob {
                path: path.to_owned(),
                sha: item["sha"].as_str().unwrap_or_default().to_owned(),
                size: item["size"].as_u64().unwrap_or(0),
                executable: mode == "100755",
                symlink: mode == "120000",
            });
        }
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let by_path: std::collections::BTreeMap<&str, &ListedBlob> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let wanted_owned: std::collections::BTreeSet<String> = content_paths
        .iter()
        .cloned()
        .chain(
            entries
                .iter()
                .filter(|entry| entry.path.starts_with(".github/ISSUE_TEMPLATE/"))
                .map(|entry| entry.path.clone()),
        )
        .collect();
    let mut wanted: Vec<(&ListedBlob, String)> = Vec::new();
    let mut total: u64 = 0;
    for path in wanted_owned {
        let Some(entry) = by_path.get(path.as_str()) else {
            continue;
        };
        if entry.symlink || entry.sha.is_empty() {
            continue;
        }
        if !limits::file_fits(entry.size) {
            truncated = true;
            continue;
        }
        total = total.saturating_add(entry.size);
        if total > u64::try_from(limits::MAX_COMPRESSED_BYTES).unwrap_or(u64::MAX) {
            truncated = true;
            break;
        }
        wanted.push((entry, entry.sha.clone()));
    }
    let mut contents: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    let mut queue = wanted.into_iter();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..SELECTIVE_CONTENT_CONCURRENCY {
        let Some((entry, sha)) = queue.next() else {
            break;
        };
        spawn_blob(
            &mut set,
            &client,
            &api,
            &token,
            repo,
            entry.path.clone(),
            sha,
        );
    }
    while let Some(joined) = set.join_next().await {
        let (path, data) = joined.map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("a blob reader task failed: {err}"),
            )
        })??;
        contents.insert(path, data);
        if let Some((entry, sha)) = queue.next() {
            spawn_blob(
                &mut set,
                &client,
                &api,
                &token,
                repo,
                entry.path.clone(),
                sha,
            );
        }
    }
    let mut tree = Tree::new();
    for entry in entries {
        let data = contents.remove(&entry.path).unwrap_or_default();
        tree.insert(
            entry.path,
            TreeFile {
                data,
                executable: entry.executable && !entry.symlink,
                symlink: entry.symlink,
            },
        );
    }
    Ok(SelectiveTree {
        commit,
        tree,
        truncated,
    })
}

fn spawn_blob(
    set: &mut tokio::task::JoinSet<Result<(String, Vec<u8>), AppError>>,
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    path: String,
    sha: String,
) {
    let client = client.clone();
    let api = api.to_owned();
    let token = token.to_owned();
    let repo = repo.to_owned();
    set.spawn(async move {
        let data = fetch_blob(&client, &api, &token, &repo, &sha).await?;
        Ok::<(String, Vec<u8>), AppError>((path, data))
    });
}

async fn fetch_blob(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    sha: &str,
) -> Result<Vec<u8>, AppError> {
    let url = format!("{api}/repos/{repo}/git/blobs/{sha}");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not read blob {sha} of {repo}: {err}"),
            )
        })?;
    if !response.status().is_success() {
        return Err(git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!(
                "GitHub answered {} for blob {sha} of {repo}",
                response.status()
            ),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("GitHub returned an unreadable blob {sha} of {repo}: {err}"),
        )
    })?;
    let encoded = body["content"].as_str().ok_or_else(|| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("GitHub returned no content for blob {sha} of {repo}"),
        )
    })?;
    let cleaned: String = encoded.chars().filter(|ch| !ch.is_whitespace()).collect();
    crate::github_app::base64_decode(&cleaned).map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("blob {sha} of {repo} is not valid base64: {err}"),
        )
    })
}

/// The validated result of one repository tarball, before its commit is known.
pub struct ImportedTarball {
    pub tree: Tree,
    pub skipped: Vec<SkippedEntry>,
}

async fn resolve_commit(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    git_ref: &str,
) -> Result<String, AppError> {
    let url = format!("{api}/repos/{repo}/commits/{git_ref}");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not resolve {repo}@{git_ref}: {err}"),
            )
        })?;
    if !response.status().is_success() {
        return Err(git_error(
            "workspace_git_not_found",
            StatusCode::NOT_FOUND,
            format!(
                "repository or ref not found: {repo}@{git_ref} (GitHub answered {})",
                response.status()
            ),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("GitHub returned an unreadable commit document: {err}"),
        )
    })?;
    body["sha"]
        .as_str()
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .ok_or_else(|| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("GitHub returned no commit sha for {repo}@{git_ref}"),
            )
        })
}

fn host_of(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
}

/// Whether an installation token may be sent to this URL: the API host itself or a GitHub host.
fn allowed_redirect(location: &str, api: &str) -> bool {
    let host = host_of(location);
    let api_host = host_of(api);
    !host.is_empty()
        && (host == api_host
            || host == "codeload.github.com"
            || host == "github.com"
            || host.ends_with(".github.com"))
}

async fn download_tarball(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    commit: &str,
) -> Result<Vec<u8>, AppError> {
    let url = format!("{api}/repos/{repo}/tarball/{commit}");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not download the tarball for {repo}@{commit}: {err}"),
            )
        })?;
    let response = if response.status() == HttpStatus::FOUND
        || response.status() == HttpStatus::MOVED_PERMANENTLY
        || response.status() == HttpStatus::TEMPORARY_REDIRECT
        || response.status() == HttpStatus::PERMANENT_REDIRECT
    {
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                git_error(
                    "workspace_git_unavailable",
                    StatusCode::BAD_GATEWAY,
                    format!("GitHub redirected the tarball for {repo} without a Location"),
                )
            })?
            .to_owned();
        if !allowed_redirect(&location, api) {
            return Err(git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("GitHub redirected the tarball to an unexpected host: {location}"),
            ));
        }
        let request = client
            .request(Method::GET, &location)
            .header("User-Agent", "coding")
            .bearer_auth(token);
        request.send().await.map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("could not follow the tarball redirect for {repo}: {err}"),
            )
        })?
    } else {
        response
    };
    if !response.status().is_success() {
        return Err(git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!(
                "GitHub answered {} for the tarball of {repo}@{commit}",
                response.status()
            ),
        ));
    }
    let mut response = response;
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("the tarball download for {repo} failed: {err}"),
        )
    })? {
        if body.len() + chunk.len() > MAX_GIT_TARBALL_BYTES {
            return Err(git_error(
                "workspace_too_large",
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "the tarball for {repo}@{commit} is over the {MAX_GIT_TARBALL_BYTES}-byte cap"
                ),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Validate a GitHub tarball, strip its single top-level directory (`owner-repo-sha/`), and
/// return the landed tree with the per-entry skipped report.
///
/// # Errors
///
/// `workspace_invalid` for an archive that breaks the shared archive rules, and
/// `workspace_too_large` when the tree exceeds the workspace caps.
pub fn tree_from_tarball(blob: &[u8]) -> Result<ImportedTarball, AppError> {
    let archive = source_archive::read_tree(blob).map_err(|err| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("the repository tarball is not a valid source archive: {err}"),
        )
    })?;
    let first_path = archive
        .files
        .first()
        .map(|entry| entry.path.as_str())
        .or_else(|| archive.skipped.first().map(|entry| entry.path.as_str()));
    let prefix = first_path
        .and_then(|path| path.split_once('/'))
        .map(|(prefix, _)| prefix.to_owned());
    let Some(prefix) = prefix else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "the repository tarball carries no root directory",
        ));
    };
    let root = format!("{prefix}/");
    let mut tree = Tree::new();
    let mut total: u64 = 0;
    let mut extra_skipped: Vec<SkippedEntry> = Vec::new();
    for entry in archive.files {
        let Some(rest) = entry.path.strip_prefix(&root) else {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                "the repository tarball does not share one root directory",
            ));
        };
        if rest.is_empty() {
            continue;
        }
        validate_path(rest)
            .map_err(|err| AppError::coded(StatusCode::BAD_REQUEST, err.code(), err.to_string()))?;
        if entry.symlink {
            // The archive's top-level directory is stripped here, which changes the link's
            // depth in the workspace: re-check the target against its final path.
            let safe = std::str::from_utf8(&entry.data)
                .is_ok_and(|target| crate::workspace::safe_symlink_target(rest, target));
            if !safe {
                extra_skipped.push(SkippedEntry {
                    path: rest.to_owned(),
                    reason: REASON_UNSAFE_SYMLINK.to_owned(),
                    size: u64::try_from(entry.data.len()).unwrap_or(u64::MAX),
                });
                continue;
            }
        }
        total = total.saturating_add(u64::try_from(entry.data.len()).unwrap_or(u64::MAX));
        tree.insert(
            rest.to_owned(),
            TreeFile {
                data: entry.data,
                executable: entry.executable,
                symlink: entry.symlink,
            },
        );
    }
    if !crate::limits::entries_fit(tree.len()) {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {} files, over the {}-file cap",
                tree.len(),
                limits::MAX_ENTRIES
            ),
        ));
    }
    if !crate::limits::workspace_fits(total) {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {total} bytes, over the {}-byte cap",
                limits::MAX_WORKSPACE_BYTES
            ),
        ));
    }
    let mut skipped: Vec<SkippedEntry> = archive
        .skipped
        .into_iter()
        .map(|mut entry| {
            if let Some(rest) = entry.path.strip_prefix(&root) {
                entry.path = rest.to_owned();
            }
            entry
        })
        .collect();
    skipped.extend(extra_skipped);
    skipped.sort_by(|left, right| left.path.cmp(&right.path));
    skipped.dedup_by(|left, right| left.path == right.path);
    Ok(ImportedTarball { tree, skipped })
}
