//! `repo_tree` and `repo_file`: read a repository's pinned view in the WORKER.
//!
//! Like `github_op` ([`crate::deliver`]), this runs in the worker and never creates a Pod, so the
//! App's installation token never reaches untrusted code. The repository must be on
//! `CODING_SOURCE_REPOS` (the read allowlist, `owner/name` or `owner/*`), checked before any
//! GitHub call. A read is never authorised by the delivery write list. A tree returns sorted `{path, blob_sha}` entries with the commit the branch pinned; a
//! file returns exact UTF-8 text with its blob sha and sha256. A 403 is the App missing
//! Contents: read, reported as a typed refusal rather than a silent empty answer.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::deliver::{Github, github, github_failed};
use crate::domain::{JobError, JobInput, JobKind, MAX_READ_FILE_BYTES, ReadSpec};
use crate::github_app::GitHubApp;
use crate::store::JobClaim;

/// Read one `repo_tree`/`repo_file` claim.
///
/// # Errors
///
/// `JobError` with `source_repo_not_allowed` (the repository is off the read allowlist),
/// `read_not_configured` (no App), `github_app_error` (no installation token),
/// `github_permission_denied` (403: the App lacks Contents: read), `read_not_found` (404),
/// `read_too_large`/`read_not_utf8`/`read_not_a_file` (file bounds), or `github_api_error`.
pub async fn execute(github_app: Option<&GitHubApp>, claim: JobClaim) -> Result<Value, JobError> {
    let allowlist = crate::allowlist::configured_source_repos();
    execute_with_allowlist(github_app, claim, &allowlist).await
}

/// [`execute`] with the allowlist supplied by the caller.
///
/// The environment is read in exactly one place ([`execute`]); this seam exists for the read
/// tests, because `std::env::set_var` is unsafe in edition 2024 and a test that set it would race
/// every other test thread.
///
/// # Errors
///
/// The same classes as [`execute`].
pub async fn execute_with_allowlist(
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    allowlist: &[String],
) -> Result<Value, JobError> {
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid(format!("the job input is not a valid JobInput: {err}")))?;
    let read = input
        .read
        .clone()
        .ok_or_else(|| invalid(format!("kind {} requires input.read", claim.kind.as_str())))?;
    if !crate::allowlist::repo_allowed(allowlist, &read.repo) {
        return Err(JobError {
            code: "source_repo_not_allowed".to_owned(),
            message: format!(
                "{} is not on {}; a read may only read an allowlisted repository",
                read.repo,
                crate::allowlist::SOURCE_REPOS_ENV
            ),
            details: None,
            retryable: false,
        });
    }
    let app = github_app.ok_or_else(|| JobError {
        code: "read_not_configured".to_owned(),
        message: "the GitHub App is not configured, so nothing can be read".to_owned(),
        details: None,
        retryable: false,
    })?;
    let (token, api) = app
        .token_and_api_for(&read.repo)
        .await
        .map_err(|err| JobError {
            code: "github_app_error".to_owned(),
            message: err,
            details: None,
            retryable: false,
        })?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|err| JobError {
            code: "github_api_error".to_owned(),
            message: format!("could not build the GitHub client: {err}"),
            details: None,
            retryable: true,
        })?;
    match claim.kind {
        JobKind::RepoTree => read_tree(&client, &api, &token, &read).await,
        JobKind::RepoFile => read_file(&client, &api, &token, &read).await,
        kind => Err(invalid(format!("{} is not a read kind", kind.as_str()))),
    }
}

/// Pin a branch to its commit, then list that commit's tree.
async fn read_tree(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    read: &ReadSpec,
) -> Result<Value, JobError> {
    let commit = resolve_commit(client, api, token, read).await?;
    let tree_sha = commit_tree(client, api, token, &read.repo, &commit).await?;
    let path = format!("/repos/{}/git/trees/{tree_sha}?recursive=1", read.repo);
    let response = github(client, api, token, Method::GET, &path, None).await?;
    let body = expect_ok(&response, &path, &read.repo)?;
    let gh_truncated = body["truncated"].as_bool().unwrap_or(false);
    let limit = usize::try_from(read.limit()).unwrap_or(usize::MAX);
    let mut entries: Vec<(String, String)> = if let Some(items) = body["tree"].as_array() {
        items
            .iter()
            .filter(|item| item["type"].as_str() == Some("blob"))
            .filter_map(|item| {
                let path = item["path"].as_str()?;
                if let Some(prefix) = &read.prefix
                    && !(path == prefix || path.starts_with(&format!("{prefix}/")))
                {
                    return None;
                }
                Some((
                    path.to_owned(),
                    item["sha"].as_str().unwrap_or_default().to_owned(),
                ))
            })
            .collect()
    } else {
        Vec::new()
    };
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let total = entries.len();
    let truncated = gh_truncated || total > limit;
    entries.truncate(limit);
    let entries: Vec<Value> = entries
        .into_iter()
        .map(|(path, blob_sha)| json!({"path": path, "blob_sha": blob_sha}))
        .collect();
    Ok(json!({
        "status": "succeeded",
        "summary": format!("read {} entries of {} at {commit}", entries.len(), read.repo),
        "commit": commit,
        "entries": entries,
        "total": total,
        "truncated": truncated,
    }))
}

/// Return one file's exact text at a branch, tag or commit ref, resolved to its commit first so
/// the reported commit and the returned content cannot disagree on a moving ref.
async fn read_file(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    read: &ReadSpec,
) -> Result<Value, JobError> {
    let commit = resolve_commit(client, api, token, read).await?;
    let file_path = read
        .path
        .as_deref()
        .ok_or_else(|| invalid("kind repo_file requires input.read.path".to_owned()))?;
    let path = contents_path(&read.repo, file_path, &commit);
    let response = github(client, api, token, Method::GET, &path, None).await?;
    let body = expect_ok(&response, &path, &read.repo)?;
    if body["type"].as_str() != Some("file") {
        return Err(JobError {
            code: "read_not_a_file".to_owned(),
            message: format!("{file_path} at {} is not a file", read.git_ref),
            details: None,
            retryable: false,
        });
    }
    if let Some(size) = body["size"].as_u64()
        && size > u64::try_from(MAX_READ_FILE_BYTES).unwrap_or(u64::MAX)
    {
        return Err(too_large(file_path, size));
    }
    let Some(content) = body["content"].as_str() else {
        return Err(invalid(format!(
            "GitHub returned no content for {file_path}"
        )));
    };
    let bytes = base64_decode(content)
        .ok_or_else(|| invalid(format!("the contents of {file_path} are not valid base64")))?;
    if bytes.len() > MAX_READ_FILE_BYTES {
        return Err(too_large(
            file_path,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        ));
    }
    let text = String::from_utf8(bytes.clone()).map_err(|_| JobError {
        code: "read_not_utf8".to_owned(),
        message: format!("{file_path} is not valid UTF-8; a read returns text only"),
        details: None,
        retryable: false,
    })?;
    let content_sha256 = crate::source_archive::sha256_hex(&bytes);
    let blob_sha = body["sha"].as_str().unwrap_or_default().to_owned();
    Ok(json!({
        "status": "succeeded",
        "summary": format!("read {} ({} bytes) of {} at {commit}", file_path, bytes.len(), read.repo),
        "commit": commit,
        "path": file_path,
        "blob_sha": blob_sha,
        "content": text,
        "content_sha256": content_sha256,
        "bytes": bytes.len(),
    }))
}

/// Resolve `read.git_ref` (branch, tag or full commit) to the commit sha it names, pinning a
/// moving ref to one immutable commit for both read kinds.
async fn resolve_commit(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    read: &ReadSpec,
) -> Result<String, JobError> {
    let path = commit_lookup_path(&read.repo, &read.git_ref);
    let response = github(client, api, token, Method::GET, &path, None).await?;
    let body = expect_ok(&response, &path, &read.repo)?;
    body["sha"].as_str().map(str::to_owned).ok_or_else(|| {
        invalid(format!(
            "GitHub returned no commit sha for {} at {}",
            read.repo, read.git_ref
        ))
    })
}

/// The tree sha a commit pins.
async fn commit_tree(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    commit: &str,
) -> Result<String, JobError> {
    let path = format!("/repos/{repo}/git/commits/{commit}");
    let response = github(client, api, token, Method::GET, &path, None).await?;
    let body = expect_ok(&response, &path, repo)?;
    body["tree"]["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(format!("GitHub returned no tree for commit {commit}")))
}

/// Interpret an HTTP answer. A 403 is the App's installation lacking Contents: read, and a 404 is
/// a missing repository, ref or path; both are typed refusals, never a silent empty answer.
fn expect_ok(response: &Github, path: &str, repo: &str) -> Result<Value, JobError> {
    if response.status.is_success() {
        return Ok(response.body.clone());
    }
    if response.status == StatusCode::FORBIDDEN {
        return Err(JobError {
            code: "github_permission_denied".to_owned(),
            message: format!(
                "GitHub refused {path} with 403: the App installation needs Contents: read on \
                 {repo}"
            ),
            details: None,
            retryable: false,
        });
    }
    if response.status == StatusCode::NOT_FOUND {
        return Err(JobError {
            code: "read_not_found".to_owned(),
            message: format!("GitHub answered 404 for {path}"),
            details: None,
            retryable: false,
        });
    }
    Err(github_failed(response.status, &response.body, path))
}

fn too_large(path: &str, size: u64) -> JobError {
    JobError {
        code: "read_too_large".to_owned(),
        message: format!("{path} is {size} bytes, over the {MAX_READ_FILE_BYTES}-byte file cap"),
        details: None,
        retryable: false,
    }
}

fn invalid(message: String) -> JobError {
    JobError {
        code: "invalid_job_spec".to_owned(),
        message,
        details: None,
        retryable: false,
    }
}

/// The commits API path that resolves a branch, tag or commit ref.
fn commit_lookup_path(repo: &str, git_ref: &str) -> String {
    format!("/repos/{repo}/commits/{}", encode_path(git_ref))
}

/// The contents API path for one file pinned to a resolved commit.
fn contents_path(repo: &str, file_path: &str, commit: &str) -> String {
    format!(
        "/repos/{repo}/contents/{}?ref={}",
        encode_path(file_path),
        encode_path(commit)
    )
}

/// Percent-encode a `/`-separated path for a URL, leaving each segment's unreserved bytes.
fn encode_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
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

/// Standard base64 (with `=` padding and GitHub's line breaks) to bytes; `None` on a bad byte.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        if byte.is_ascii_whitespace() {
            continue;
        }
        let digit = value(byte)?;
        buffer = (buffer << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
        // Keep only the undecoded low bits so the accumulator cannot overflow on a long input.
        buffer &= (1u32 << bits) - 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_lookup_and_contents_paths_encode_segments() {
        assert_eq!(
            commit_lookup_path("fixture/read", "release/1.2"),
            "/repos/fixture/read/commits/release/1.2"
        );
        assert_eq!(
            commit_lookup_path("fixture/read", "v1.2.3"),
            "/repos/fixture/read/commits/v1.2.3"
        );
        // Defensive: even a value that bypassed domain validation cannot break the path.
        assert_eq!(
            commit_lookup_path("fixture/read", "a b#c"),
            "/repos/fixture/read/commits/a%20b%23c"
        );
        assert_eq!(
            contents_path("fixture/read", "src/lib.rs", "deadbeef"),
            "/repos/fixture/read/contents/src/lib.rs?ref=deadbeef"
        );
        assert_eq!(
            contents_path("fixture/read", "a b/c.txt", "deadbeef"),
            "/repos/fixture/read/contents/a%20b/c.txt?ref=deadbeef"
        );
    }
}
