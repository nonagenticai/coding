//! `repo_create`: create a new GitHub repository in an allowlisted organisation.
//!
//! Runs in the WORKER — no Pod is spawned — so the App's installation token never reaches
//! untrusted code. The organisation allowlist is `CODING_CREATE_ORGS` (comma- or
//! whitespace-separated), deliberately separate from `CODING_OUTPUT_REPOS`: creating a
//! repository is a different authority from writing into one. The new repository is created
//! with `auto_init: true` so it immediately has a base branch that `github_op` can deliver to.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::deliver::{github, github_failed};
use crate::domain::{JobError, JobInput, JobKind};
use crate::github_app::GitHubApp;
use crate::store::JobClaim;

/// The organisations a `repo_create` job may create repositories in.
const CREATE_ORGS_ENV: &str = "CODING_CREATE_ORGS";

/// The configured organisation allowlist, empty when unset.
#[must_use]
pub fn configured_create_orgs() -> Vec<String> {
    parse_orgs(&std::env::var(CREATE_ORGS_ENV).unwrap_or_default())
}

fn parse_orgs(raw: &str) -> Vec<String> {
    raw.split([',', ' '])
        .map(str::trim)
        .filter(|org| !org.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Execute one `repo_create` claim using the environment allowlist.
///
/// # Errors
///
/// `JobError` with `repo_create_not_configured`, `create_org_not_allowed`, `github_app_error`,
/// `repo_create_conflict` (422: the repository already exists or the name is refused) or
/// `github_api_error`.
pub async fn execute(github_app: Option<&GitHubApp>, claim: JobClaim) -> Result<Value, JobError> {
    let allow = configured_create_orgs();
    execute_with_allowlist(github_app, claim, &allow).await
}

/// [`execute`] with the organisation allowlist supplied by the caller (the test seam; the
/// environment is read in exactly one place, [`execute`]).
///
/// # Errors
///
/// The same classes as [`execute`].
#[allow(clippy::too_many_lines)] // reason: one linear create-then-fetch sequence; the order matters.
pub async fn execute_with_allowlist(
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    allowlist: &[String],
) -> Result<Value, JobError> {
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid(format!("the job input is not a valid JobInput: {err}")))?;
    input
        .validate(JobKind::RepoCreate)
        .map_err(|err| invalid(format!("the job input is invalid: {}", err.message)))?;
    let Some(spec) = input.repo_create.clone() else {
        return Err(invalid("repo_create requires input.repo_create".to_owned()));
    };
    let (org, name) = spec
        .repo
        .split_once('/')
        .ok_or_else(|| invalid("repo_create.repo must be owner/name".to_owned()))?;
    if !allowlist
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(org))
    {
        return Err(JobError {
            code: "create_org_not_allowed".to_owned(),
            message: format!(
                "organisation {org:?} is not on {CREATE_ORGS_ENV}; a repo_create job may only \
                 create repositories in an allowlisted organisation"
            ),
            details: None,
            retryable: false,
        });
    }
    let app = github_app.ok_or_else(|| JobError {
        code: "repo_create_not_configured".to_owned(),
        message: "the GitHub App is not configured, so no repository can be created".to_owned(),
        details: None,
        retryable: false,
    })?;
    let (token, api) = app
        .token_and_api_for(&spec.repo)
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

    let create_path = format!("/orgs/{org}/repos");
    let mut body = json!({
        "name": name,
        "private": spec.private,
        "auto_init": true,
    });
    if let Some(description) = &spec.description {
        body["description"] = json!(description);
    }
    let created = github(
        &client,
        &api,
        &token,
        Method::POST,
        &create_path,
        Some(&body),
    )
    .await?;
    let created_body = if created.status.is_success() {
        created.body
    } else if created.status == StatusCode::UNPROCESSABLE_ENTITY && claim.attempts > 1 {
        // A lease retry after the first attempt created the repository: the POST now answers
        // 422 because the name exists. Read it back and finish as the same success.
        let lookup_path = format!("/repos/{org}/{name}");
        let lookup = github(&client, &api, &token, Method::GET, &lookup_path, None).await?;
        if lookup.status.is_success() {
            lookup.body
        } else {
            return Err(repo_conflict(org, name, &created.body));
        }
    } else if created.status == StatusCode::UNPROCESSABLE_ENTITY {
        return Err(repo_conflict(org, name, &created.body));
    } else {
        return Err(github_failed(created.status, &created.body, &create_path));
    };
    let default_branch = created_body["default_branch"]
        .as_str()
        .filter(|branch| !branch.is_empty())
        .unwrap_or("main")
        .to_owned();
    let full_name = created_body["full_name"]
        .as_str()
        .unwrap_or(&spec.repo)
        .to_owned();
    let url = created_body["html_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // The initial commit `auto_init` created: fetched so a caller can pin it immediately.
    let commits_path = format!("/repos/{full_name}/commits/{default_branch}");
    let commit = github(&client, &api, &token, Method::GET, &commits_path, None).await?;
    let commit_sha = if commit.status.is_success() {
        commit.body["sha"].as_str().map(str::to_owned)
    } else if commit.status == StatusCode::NOT_FOUND || commit.status == StatusCode::CONFLICT {
        // GitHub may report an empty repository briefly right after creation; the repository
        // exists, the branch just is not readable yet. Report success without a commit sha.
        None
    } else {
        return Err(github_failed(commit.status, &commit.body, &commits_path));
    };

    let mut result = json!({
        "status": "succeeded",
        "summary": format!("created {full_name}"),
        "repo": full_name,
        "url": url,
        "private": spec.private,
        "default_branch": default_branch,
    });
    if let Some(sha) = commit_sha {
        result["commit"] = json!(sha);
    }
    Ok(result)
}

fn repo_conflict(org: &str, name: &str, body: &Value) -> JobError {
    JobError {
        code: "repo_create_conflict".to_owned(),
        message: format!("{org}/{name} was refused by GitHub (it may already exist): {body}"),
        details: Some(body.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orgs_parse_from_commas_and_spaces() {
        assert_eq!(parse_orgs("acme, other"), vec!["acme", "other"]);
        assert_eq!(parse_orgs("   "), Vec::<String>::new());
        assert_eq!(parse_orgs("acme"), vec!["acme"]);
    }
}
