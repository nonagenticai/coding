//! Seed a workspace from a GitHub repository: one tarball request with the App installation
//! token, bounded and validated through the same archive rules a Pod uses.
//!
//! The repository must be on `CODING_SOURCE_REPOS` — the read allowlist (`owner/name` or
//! `owner/*`) — checked before any GitHub call. Delivery's write allowlist and the create-org
//! list are different authorities and are never consulted here. The tarball is
//! streamed with a hard byte cap; redirects are followed only to GitHub's own hosts, with the
//! installation token re-attached explicitly (the HTTP client strips credentials across hosts).

use std::time::Duration;

use axum::http::StatusCode;
use reqwest::{Method, StatusCode as HttpStatus, redirect};
use serde_json::Value;

use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::source_archive;
use crate::workspace::{Tree, TreeFile, validate_path};

/// The largest tarball accepted from GitHub (compressed), matching the upload archive cap.
pub const MAX_GIT_TARBALL_BYTES: usize = source_archive::MAX_COMPRESSED_BYTES;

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

/// Fetch a repository at a ref and return `(commit_sha, tree)`.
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
) -> Result<(String, Tree), AppError> {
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
    let token = app
        .installation_token()
        .await
        .map_err(|err| git_error("github_app_error", StatusCode::BAD_GATEWAY, err))?;
    let api = app.api_base().trim_end_matches('/').to_owned();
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
    let tree = tree_from_tarball(&tarball)?;
    Ok((commit, tree))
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

/// Validate a GitHub tarball and strip its single top-level directory (`owner-repo-sha/`).
///
/// # Errors
///
/// `workspace_invalid` for an archive that breaks the shared archive rules, and
/// `workspace_too_large` when the tree exceeds the workspace caps.
pub fn tree_from_tarball(blob: &[u8]) -> Result<Tree, AppError> {
    let entries = source_archive::read_entries(blob).map_err(|err| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("the repository tarball is not a valid source archive: {err}"),
        )
    })?;
    let prefix = entries
        .first()
        .and_then(|entry| entry.path.split_once('/'))
        .map(|(prefix, _)| prefix.to_owned());
    let Some(prefix) = prefix else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "the repository tarball carries no root directory",
        ));
    };
    let mut tree = Tree::new();
    let mut total: u64 = 0;
    for entry in entries {
        let Some(rest) = entry.path.strip_prefix(&format!("{prefix}/")) else {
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
        total = total.saturating_add(u64::try_from(entry.data.len()).unwrap_or(u64::MAX));
        tree.insert(
            rest.to_owned(),
            TreeFile {
                data: entry.data,
                executable: entry.executable,
            },
        );
    }
    if tree.is_empty() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "the repository tarball contains no files",
        ));
    }
    if tree.len() > crate::workspace::MAX_WORKSPACE_FILES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {} files, over the {}-file cap",
                tree.len(),
                crate::workspace::MAX_WORKSPACE_FILES
            ),
        ));
    }
    if total > crate::workspace::MAX_WORKSPACE_BYTES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {total} bytes, over the {}-byte cap",
                crate::workspace::MAX_WORKSPACE_BYTES
            ),
        ));
    }
    Ok(tree)
}
