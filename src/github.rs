//! `github`: the worker-side PR feedback and comment loop (no Pod).
//!
//! Reads (`pr_state`, `pr_checks`, `pr_files`, `pr_comments`, `issue`, `issue_comments`,
//! `branch`, `compare`) need the repository on `CODING_SOURCE_REPOS`; comments (`pr_comment`,
//! `issue_comment`) need it on `CODING_OUTPUT_REPOS`. No merge, fork or branch-write operation
//! exists here. The App installation token stays in the worker.

use std::time::Duration;

use reqwest::Method;
use serde_json::{Value, json};

use crate::deliver::{github, github_failed, github_once};
use crate::domain::{GithubOperation, GithubSpec, JobError, JobInput, JobKind};
use crate::github_app::GitHubApp;
use crate::store::JobClaim;

/// Maximum pages scanned when looking for this job's own comment marker.
const MAX_DEDUPE_PAGES: u32 = 5;
/// Maximum text kept from any single message/body field.
const MAX_TEXT_BYTES: usize = 4_096;
/// Maximum patch text kept for one file.
const MAX_PATCH_BYTES: usize = 4_096;
/// Maximum list items returned per section.
const MAX_ITEMS: usize = 100;

/// Execute a `github` claim using the environment allowlists.
///
/// # Errors
///
/// `JobError` with `source_repo_not_allowed`, `output_repo_not_allowed`,
/// `github_app_error`, `github_api_error` or `invalid_job_spec`.
pub async fn execute(github_app: Option<&GitHubApp>, claim: JobClaim) -> Result<Value, JobError> {
    let read = crate::allowlist::configured_source_repos();
    let write = crate::deliver::configured_output_repos();
    execute_with_allowlist(github_app, claim, &read, &write).await
}

/// [`execute`] with the read/write allowlists supplied by the caller (the test seam).
///
/// # Errors
///
/// The same classes as [`execute`].
pub async fn execute_with_allowlist(
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    read_allowlist: &[String],
    write_allowlist: &[String],
) -> Result<Value, JobError> {
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid(format!("the job input is not a valid JobInput: {err}")))?;
    input
        .validate(JobKind::Github)
        .map_err(|err| invalid(format!("the job input is invalid: {}", err.message)))?;
    let spec = input
        .github
        .clone()
        .ok_or_else(|| invalid("kind github requires input.github".to_owned()))?;
    if spec.operation.is_write() {
        if !crate::allowlist::repo_allowed(write_allowlist, &spec.repo) {
            return Err(JobError {
                code: "output_repo_not_allowed".to_owned(),
                message: format!(
                    "{} is not on {}; a comment may only target an allowlisted repository",
                    spec.repo,
                    crate::allowlist::OUTPUT_REPOS_ENV
                ),
                details: None,
                retryable: false,
            });
        }
    } else if !crate::allowlist::repo_allowed(read_allowlist, &spec.repo) {
        return Err(JobError {
            code: "source_repo_not_allowed".to_owned(),
            message: format!(
                "{} is not on {}; a github read may only target an allowlisted repository",
                spec.repo,
                crate::allowlist::SOURCE_REPOS_ENV
            ),
            details: None,
            retryable: false,
        });
    }
    let app = github_app.ok_or_else(|| JobError {
        code: "github_app_error".to_owned(),
        message: "the GitHub App is not configured, so no GitHub operation can run".to_owned(),
        details: None,
        retryable: false,
    })?;
    let token = app.installation_token().await.map_err(|err| JobError {
        code: "github_app_error".to_owned(),
        message: err,
        details: None,
        retryable: false,
    })?;
    let api = app.api_base().trim_end_matches('/').to_owned();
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
    let data = run_operation(&client, &api, &token, &claim.id, &spec).await?;
    let summary = format!("github {} on {}", spec.operation.as_str(), spec.repo);
    Ok(json!({
        "status": "succeeded",
        "summary": summary,
        "operation": spec.operation.as_str(),
        "repo": spec.repo,
        "data": data,
    }))
}

#[allow(clippy::too_many_lines)] // reason: one match over every closed GitHub operation.
async fn run_operation(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    job_id: &str,
    spec: &GithubSpec,
) -> Result<Value, JobError> {
    let repo = &spec.repo;
    match spec.operation {
        GithubOperation::PrState => {
            let pr = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/pulls/{}", number(spec)?),
            )
            .await?;
            Ok(pr_state(&pr))
        }
        GithubOperation::PrChecks => {
            let pr = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/pulls/{}", number(spec)?),
            )
            .await?;
            let head = pr["head"]["sha"]
                .as_str()
                .ok_or_else(|| invalid("the pull request has no head sha".to_owned()))?
                .to_owned();
            let (runs, next) = paged(
                client,
                api,
                token,
                &format!("/repos/{repo}/commits/{head}/check-runs"),
                spec,
            )
            .await?;
            let combined = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/commits/{head}/status"),
            )
            .await?;
            let check_runs: Vec<Value> = runs
                .iter()
                .map(|run| {
                    json!({
                        "id": run["id"],
                        "name": run["name"],
                        "status": run["status"],
                        "conclusion": run["conclusion"],
                        "started_at": run["started_at"],
                        "completed_at": run["completed_at"],
                        "url": run["html_url"],
                        "title": bounded(run["output"]["title"].as_str().unwrap_or_default(), 256),
                        "summary": bounded(run["output"]["summary"].as_str().unwrap_or_default(), 1024),
                    })
                })
                .collect();
            let statuses: Vec<Value> = combined["statuses"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .take(MAX_ITEMS)
                        .map(|status| {
                            json!({
                                "context": status["context"],
                                "state": status["state"],
                                "description": bounded(status["description"].as_str().unwrap_or_default(), 512),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({
                "head_sha": head,
                "check_runs": check_runs,
                "next": next,
                "combined_state": combined["state"],
                "statuses": statuses,
            }))
        }
        GithubOperation::PrFiles => {
            let (files, next) = paged(
                client,
                api,
                token,
                &format!("/repos/{repo}/pulls/{}/files", number(spec)?),
                spec,
            )
            .await?;
            let items: Vec<Value> = files
                .iter()
                .take(MAX_ITEMS)
                .map(|file| {
                    json!({
                        "filename": file["filename"],
                        "status": file["status"],
                        "additions": file["additions"],
                        "deletions": file["deletions"],
                        "changes": file["changes"],
                        "previous_filename": file["previous_filename"],
                        "patch": bounded(file["patch"].as_str().unwrap_or_default(), MAX_PATCH_BYTES),
                    })
                })
                .collect();
            Ok(json!({"files": items, "next": next}))
        }
        GithubOperation::PrComments => {
            let number = number(spec)?;
            let (issue_comments, issue_next) = paged(
                client,
                api,
                token,
                &format!("/repos/{repo}/issues/{number}/comments"),
                spec,
            )
            .await?;
            let (review_comments, review_next) = paged(
                client,
                api,
                token,
                &format!("/repos/{repo}/pulls/{number}/comments"),
                spec,
            )
            .await?;
            Ok(json!({
                "issue_comments": comments(&issue_comments),
                "issue_next": issue_next,
                "review_comments": review_comments
                    .iter()
                    .take(MAX_ITEMS)
                    .map(|comment| json!({
                        "id": comment["id"],
                        "path": comment["path"],
                        "line": comment["line"],
                        "user": comment["user"]["login"],
                        "body": bounded(comment["body"].as_str().unwrap_or_default(), MAX_TEXT_BYTES),
                        "url": comment["html_url"],
                    }))
                    .collect::<Vec<_>>(),
                "review_next": review_next,
            }))
        }
        GithubOperation::Issue => {
            let issue = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/issues/{}", number(spec)?),
            )
            .await?;
            Ok(issue_state(&issue))
        }
        GithubOperation::IssueComments => {
            let (items, next) = paged(
                client,
                api,
                token,
                &format!("/repos/{repo}/issues/{}/comments", number(spec)?),
                spec,
            )
            .await?;
            Ok(json!({"comments": comments(&items), "next": next}))
        }
        GithubOperation::Branch => {
            let git_ref = spec
                .git_ref
                .as_deref()
                .ok_or_else(|| invalid("branch requires input.github.ref".to_owned()))?;
            let reference = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/git/ref/heads/{git_ref}"),
            )
            .await?;
            Ok(json!({"ref": git_ref, "commit": reference["object"]["sha"]}))
        }
        GithubOperation::Compare => {
            let base = spec
                .base
                .as_deref()
                .ok_or_else(|| invalid("compare requires input.github.base".to_owned()))?;
            let head = spec
                .git_ref
                .as_deref()
                .ok_or_else(|| invalid("compare requires input.github.ref".to_owned()))?;
            let compared = get(
                client,
                api,
                token,
                &format!("/repos/{repo}/compare/{base}...{head}"),
            )
            .await?;
            let commits: Vec<Value> = compared["commits"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .take(MAX_ITEMS)
                        .map(|commit| {
                            json!({
                                "sha": commit["sha"],
                                "message": bounded(commit["commit"]["message"].as_str().unwrap_or_default(), 512),
                                "author": commit["commit"]["author"]["name"],
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let files: Vec<Value> = compared["files"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .take(MAX_ITEMS)
                        .map(|file| {
                            json!({
                                "filename": file["filename"],
                                "status": file["status"],
                                "additions": file["additions"],
                                "deletions": file["deletions"],
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({
                "status": compared["status"],
                "ahead_by": compared["ahead_by"],
                "behind_by": compared["behind_by"],
                "total_commits": compared["total_commits"],
                "commits": commits,
                "files": files,
            }))
        }
        GithubOperation::PrComment | GithubOperation::IssueComment => {
            post_comment(client, api, token, job_id, spec).await
        }
    }
}

fn number(spec: &GithubSpec) -> Result<u64, JobError> {
    spec.number
        .ok_or_else(|| invalid("input.github.number is required for this operation".to_owned()))
}

fn bounded(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn pr_state(pr: &Value) -> Value {
    json!({
        "number": pr["number"],
        "state": pr["state"],
        "draft": pr["draft"],
        "merged": pr["merged"],
        "mergeable": pr["mergeable"],
        "title": pr["title"],
        "body": bounded(pr["body"].as_str().unwrap_or_default(), MAX_TEXT_BYTES),
        "url": pr["html_url"],
        "user": pr["user"]["login"],
        "head_ref": pr["head"]["ref"],
        "head_sha": pr["head"]["sha"],
        "base_ref": pr["base"]["ref"],
        "base_sha": pr["base"]["sha"],
        "created_at": pr["created_at"],
        "updated_at": pr["updated_at"],
    })
}

fn issue_state(issue: &Value) -> Value {
    let labels: Vec<Value> = issue["labels"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .take(MAX_ITEMS)
                .map(|label| label["name"].clone())
                .collect()
        })
        .unwrap_or_default();
    json!({
        "number": issue["number"],
        "state": issue["state"],
        "title": issue["title"],
        "body": bounded(issue["body"].as_str().unwrap_or_default(), MAX_TEXT_BYTES),
        "url": issue["html_url"],
        "user": issue["user"]["login"],
        "labels": labels,
        "comments": issue["comments"],
        "created_at": issue["created_at"],
        "closed_at": issue["closed_at"],
    })
}

fn comments(items: &[Value]) -> Vec<Value> {
    items
        .iter()
        .take(MAX_ITEMS)
        .map(|comment| {
            json!({
                "id": comment["id"],
                "user": comment["user"]["login"],
                "body": bounded(comment["body"].as_str().unwrap_or_default(), MAX_TEXT_BYTES),
                "url": comment["html_url"],
                "created_at": comment["created_at"],
            })
        })
        .collect()
}

async fn get(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    path: &str,
) -> Result<Value, JobError> {
    let response = github(client, api, token, Method::GET, path, None).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, path));
    }
    Ok(response.body)
}

async fn paged(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    base_path: &str,
    spec: &GithubSpec,
) -> Result<(Vec<Value>, Option<u32>), JobError> {
    let page = spec.page.unwrap_or(1);
    let per_page = spec.per_page.unwrap_or(100);
    let path = format!("{base_path}?per_page={per_page}&page={page}");
    let response = github(client, api, token, Method::GET, &path, None).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &path));
    }
    let items = response.body.as_array().cloned().unwrap_or_default();
    let next = (items.len() == per_page as usize && page < 1000).then_some(page + 1);
    let mut items = items;
    items.truncate(MAX_ITEMS);
    Ok((items, next))
}

fn marker(job_id: &str) -> String {
    format!("<!-- coding-job:{job_id} -->")
}

async fn post_comment(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    job_id: &str,
    spec: &GithubSpec,
) -> Result<Value, JobError> {
    let number = number(spec)?;
    let body = spec
        .body
        .as_deref()
        .ok_or_else(|| invalid("input.github.body is required for a comment".to_owned()))?;
    let marker = marker(job_id);
    let list_path = format!("/repos/{}/issues/{number}/comments", spec.repo);
    for page in 1..=MAX_DEDUPE_PAGES {
        let path = format!("{list_path}?per_page=100&page={page}");
        let response = github(client, api, token, Method::GET, &path, None).await?;
        if !response.status.is_success() {
            return Err(github_failed(response.status, &response.body, &path));
        }
        let items = response.body.as_array().cloned().unwrap_or_default();
        if let Some(existing) = items.iter().find(|comment| {
            comment["body"]
                .as_str()
                .is_some_and(|text| text.contains(&marker))
        }) {
            return Ok(json!({
                "comment_id": existing["id"],
                "url": existing["html_url"],
                "deduplicated": true,
            }));
        }
        if items.len() < 100 {
            break;
        }
    }
    let payload = json!({"body": format!("{body}\n\n{marker}")});
    let response =
        github_once(client, api, token, Method::POST, &list_path, Some(&payload)).await?;
    if !response.status.is_success() {
        return Err(github_failed(response.status, &response.body, &list_path));
    }
    Ok(json!({
        "comment_id": response.body["id"],
        "url": response.body["html_url"],
        "deduplicated": false,
    }))
}

fn invalid(message: String) -> JobError {
    JobError {
        code: "invalid_job_spec".to_owned(),
        message,
        details: None,
        retryable: false,
    }
}
