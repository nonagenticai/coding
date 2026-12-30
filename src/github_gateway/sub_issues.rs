//! Sub-issues: list, link and unlink, by issue number and within one repository.
//!
//! GitHub links by database id and accepts an issue of any repository. The gateway takes a number
//! and resolves it in `repo`, so a link cannot reach outside the allowlisted repository.

use reqwest::Method;
use serde_json::{Value, json};

use super::{Api, GithubOp, GithubRequest, bad, need, push_paging, query_string};
use crate::error::AppError;

/// Check the fields of the sub-issue operations.
pub(super) fn validate(req: &GithubRequest) -> Result<(), AppError> {
    let parent = need(req.issue_number, "issue_number")?;
    if req.op == GithubOp::IssuesSubIssuesList {
        return Ok(());
    }
    match need(req.sub_issue_number, "sub_issue_number")? {
        0 => Err(bad("sub_issue_number must be >= 1".to_owned())),
        child if child == parent => Err(bad("an issue cannot be its own sub-issue".to_owned())),
        _ => Ok(()),
    }
}

/// `issues_sub_issues_list`: one page of the parent's children.
pub(super) async fn list(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let parent = need(req.issue_number, "issue_number")?;
    let mut pairs = Vec::new();
    push_paging(&mut pairs, req);
    let path = format!(
        "/repos/{repo}/issues/{parent}/sub_issues{}",
        query_string(&pairs)
    );
    let children = api.expect_ok(Method::GET, &path, None).await?;
    // A child can be an issue of a repository the caller may not read.
    let children: Vec<Value> = children
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter(|child| repository(child).is_some_and(|home| home.eq_ignore_ascii_case(repo)))
        .map(summary)
        .collect();
    Ok(json!({
        "repo": repo,
        "issue_number": parent,
        "count": children.len(),
        "sub_issues": children,
    }))
}

/// `issues_sub_issues_add` and `issues_sub_issues_remove`.
pub(super) async fn change(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let repo = req.repo.as_str();
    let parent = need(req.issue_number, "issue_number")?;
    let number = need(req.sub_issue_number, "sub_issue_number")?;
    let child = api
        .expect_ok(Method::GET, &format!("/repos/{repo}/issues/{number}"), None)
        .await?;
    if child.get("pull_request").is_some() {
        return Err(bad(format!("#{number} is a pull request, not an issue")));
    }
    // A transferred issue redirects to its new repository.
    let home = repository(&child);
    if home.is_none_or(|home| !home.eq_ignore_ascii_case(repo)) {
        return Err(bad(format!("#{number} is not an issue of {repo}")));
    }
    let id = need(child["id"].as_u64(), "the sub-issue's id")?;
    let linked = req.op == GithubOp::IssuesSubIssuesAdd;
    let (method, endpoint) = if linked {
        (Method::POST, "sub_issues")
    } else {
        (Method::DELETE, "sub_issue")
    };
    api.expect_ok(
        method,
        &format!("/repos/{repo}/issues/{parent}/{endpoint}"),
        Some(&json!({ "sub_issue_id": id })),
    )
    .await?;
    Ok(json!({
        "repo": repo,
        "issue_number": parent,
        "sub_issue": summary(&child),
        "linked": linked,
    }))
}

/// `owner/name` from an issue's `repository_url`.
fn repository(issue: &Value) -> Option<&str> {
    let (_, repo) = issue["repository_url"].as_str()?.split_once("/repos/")?;
    Some(repo)
}

fn summary(issue: &Value) -> Value {
    json!({
        "number": issue["number"],
        "title": issue["title"],
        "state": issue["state"],
        "state_reason": issue["state_reason"],
        "repo": repository(issue),
        "url": issue["html_url"],
    })
}
