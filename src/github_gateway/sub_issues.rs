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

/// Remove what an issue document says about related issues of other repositories: a parent outside
/// `repo`, and the sub-issue totals, which count children wherever they are.
pub(super) fn without_foreign_links(mut answer: Value, repo: &str) -> Value {
    let issues = match &mut answer {
        Value::Array(issues) => issues.as_mut_slice(),
        issue => std::slice::from_mut(issue),
    };
    for issue in issues.iter_mut().filter_map(Value::as_object_mut) {
        issue.remove("sub_issues_summary");
        let own_parent = issue
            .get("parent_issue_url")
            .and_then(Value::as_str)
            .and_then(|url| url.split_once("/repos/"))
            .and_then(|(_, rest)| rest.split_once("/issues/"))
            .is_some_and(|(home, _)| home.eq_ignore_ascii_case(repo));
        if !own_parent {
            issue.remove("parent_issue_url");
        }
    }
    answer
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
